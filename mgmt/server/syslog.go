package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strconv"
	"time"
)

const (
	netTCP        = "tcp"
	syslogTimeout = 10 * time.Second
	syslogApp     = "portmanagster-server"
)

var (
	// ErrBadSyslog is returned for an invalid syslog URL.
	ErrBadSyslog = errors.New("the syslog URL must be udp://, tcp:// or tls://HOST[:PORT]")
	// ErrBadFacility is returned for an unknown syslog facility.
	ErrBadFacility = errors.New("unknown syslog facility, use user, daemon, auth or local0 to local7")
)

// syslogPorts are the default ports of the transports.
var syslogPorts = map[string]string{"udp": "514", netTCP: "601", "tls": "6514"}

// syslogFacilities are the facilities that can be chosen.
var syslogFacilities = map[string]int{
	"user": 1, "daemon": 3, "auth": 4,
	"local0": 16, "local1": 17, "local2": 18, "local3": 19,
	"local4": 20, "local5": 21, "local6": 22, "local7": 23,
}

// Syslog sends alert events as RFC 5424 messages to a syslog server over
// UDP, TCP or TLS. The message is the JSON of the webhook.
type Syslog struct {
	network  string
	addr     string
	tls      *tls.Config
	minLevel string
	facility int
	hostname string
	pid      int
	log      *slog.Logger
	queue    chan AlertEvent

	conn net.Conn
}

// NewSyslog returns a syslog sender for the URL that sends the alerts of
// minLevel and above, e.g. udp://siem.lan, tcp://siem.lan:601 or
// tls://siem.lan:6514?facility=local3. tlsConfig is used for tls://; nil
// checks the server with the system roots.
func NewSyslog(rawURL, minLevel string, tlsConfig *tls.Config, logger *slog.Logger) (*Syslog, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" || u.Path != "" && u.Path != "/" || u.User != nil {
		return nil, ErrBadSyslog
	}
	port, ok := syslogPorts[u.Scheme]
	if !ok {
		return nil, ErrBadSyslog
	}
	if u.Port() != "" {
		port = u.Port()
	}
	facility := syslogFacilities["daemon"]
	if name := u.Query().Get("facility"); name != "" {
		facility, ok = syslogFacilities[name]
		if !ok {
			return nil, ErrBadFacility
		}
	}
	if minLevel == "" {
		minLevel = LevelInfo
	}
	err = CheckLevel(minLevel)
	if err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	hostname, _ := os.Hostname()
	l := &Syslog{
		network:  u.Scheme,
		addr:     net.JoinHostPort(u.Hostname(), port),
		minLevel: minLevel,
		facility: facility,
		hostname: hostname,
		pid:      os.Getpid(),
		log:      logger,
		queue:    make(chan AlertEvent, webhookQueue),
	}
	if u.Scheme == "tls" {
		l.network = netTCP
		l.tls = &tls.Config{MinVersion: tls.VersionTLS12}
		if tlsConfig != nil {
			l.tls = tlsConfig.Clone()
		}
		if l.tls.ServerName == "" {
			l.tls.ServerName = u.Hostname()
		}
	}
	return l, nil
}

// Addr returns the address of the syslog server, for log messages.
func (l *Syslog) Addr() string {
	return l.addr
}

// Notify queues the events of minLevel and above. It does not block; when
// the queue is full, events are dropped and logged.
func (l *Syslog) Notify(events []AlertEvent) {
	for _, ev := range events {
		if LevelRank(ev.Alert.Level) < LevelRank(l.minLevel) {
			continue
		}
		select {
		case l.queue <- ev:
		default:
			l.log.Warn("alert syslog queue full, event dropped", "alert", ev.Alert.ID, "event", ev.Event)
		}
	}
}

// Run sends the queued events until ctx is done.
func (l *Syslog) Run(ctx context.Context) {
	defer l.Close()
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-l.queue:
			l.deliver(ctx, ev)
		}
	}
}

// Close closes the connection.
func (l *Syslog) Close() {
	if l.conn != nil {
		_ = l.conn.Close()
		l.conn = nil
	}
}

// Send writes one event. A broken connection is dialed again once.
func (l *Syslog) Send(ctx context.Context, ev AlertEvent) error {
	msg, err := l.format(ev, time.Now())
	if err != nil {
		return err
	}
	if l.network == netTCP {
		// Octet counting (RFC 6587, RFC 5425).
		msg = append([]byte(strconv.Itoa(len(msg))+" "), msg...)
	}
	for attempt := 0; ; attempt++ {
		err = l.write(ctx, msg)
		if err == nil || attempt > 0 {
			return err
		}
		l.Close()
	}
}

// format returns the RFC 5424 message of an event.
func (l *Syslog) format(ev AlertEvent, now time.Time) ([]byte, error) {
	body, err := json.Marshal(&WebhookPayload{
		Event: ev.Event,
		Text:  AlertText(ev),
		Alert: ev.Alert,
		Time:  now.UTC().Truncate(time.Second),
	})
	if err != nil {
		return nil, err
	}
	hostname := l.hostname
	if hostname == "" {
		hostname = "-"
	}
	head := fmt.Sprintf("<%d>1 %s %s %s %d %s - ", l.facility*8+syslogSeverity(ev), now.UTC().Format(time.RFC3339),
		hostname, syslogApp, l.pid, ev.Event)
	return append([]byte(head), body...), nil
}

func (l *Syslog) write(ctx context.Context, msg []byte) error {
	if l.conn != nil && l.network == netTCP && !connAlive(l.conn) {
		l.Close()
	}
	if l.conn == nil {
		ctx, cancel := context.WithTimeout(ctx, syslogTimeout)
		defer cancel()
		dialer := &net.Dialer{}
		var conn net.Conn
		var err error
		if l.tls != nil {
			conn, err = (&tls.Dialer{NetDialer: dialer, Config: l.tls}).DialContext(ctx, l.network, l.addr)
		} else {
			conn, err = dialer.DialContext(ctx, l.network, l.addr)
		}
		if err != nil {
			return fmt.Errorf("connect to syslog %s: %w", l.addr, err)
		}
		l.conn = conn
	}
	_ = l.conn.SetWriteDeadline(time.Now().Add(syslogTimeout))
	_, err := l.conn.Write(msg)
	if err != nil {
		return fmt.Errorf("write to syslog %s: %w", l.addr, err)
	}
	return nil
}

func (l *Syslog) deliver(ctx context.Context, ev AlertEvent) {
	var err error
	for attempt := 0; ; attempt++ {
		err = l.Send(ctx, ev)
		if err == nil {
			return
		}
		if attempt >= len(webhookRetries) {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(webhookRetries[attempt]):
		}
	}
	l.log.Error("alert syslog failed", "addr", l.addr, "alert", ev.Alert.ID, "event", ev.Event, "err", err)
}

// syslogSeverity maps the level of an alert to a syslog severity; resolved
// alerts are notices.
func syslogSeverity(ev AlertEvent) int {
	if ev.Event == EventResolved {
		return 5
	}
	switch ev.Alert.Level {
	case LevelCritical:
		return 2
	case LevelWarning:
		return 4
	default:
		return 6
	}
}

// connAlive tells whether a stream connection was not closed by the peer: a
// write to a closed connection succeeds once and the message is lost. The
// syslog server sends nothing, so a read that times out means it is open.
func connAlive(conn net.Conn) bool {
	_ = conn.SetReadDeadline(time.Now().Add(time.Millisecond))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	var buf [1]byte
	_, err := conn.Read(buf[:])
	netErr, ok := errors.AsType[net.Error](err)
	return ok && netErr.Timeout()
}
