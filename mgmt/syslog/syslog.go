// Package syslog sends RFC 5424 messages to a syslog server over UDP, TCP or
// TLS. It is used for the alerts of the management server and for the
// connection events of the Portmaster.
package syslog

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"time"
)

// Severities of RFC 5424.
const (
	SeverityCritical = 2
	SeverityWarning  = 4
	SeverityNotice   = 5
	SeverityInfo     = 6
)

const (
	netTCP  = "tcp"
	timeout = 10 * time.Second
)

var (
	// ErrBadURL is returned for an invalid syslog URL.
	ErrBadURL = errors.New("the syslog URL must be udp://, tcp:// or tls://HOST[:PORT]")
	// ErrBadFacility is returned for an unknown syslog facility.
	ErrBadFacility = errors.New("unknown syslog facility, use user, daemon, auth or local0 to local7")
)

// ports are the default ports of the transports.
var ports = map[string]string{"udp": "514", netTCP: "601", "tls": "6514"}

// facilities are the facilities that can be chosen.
var facilities = map[string]int{
	"user": 1, "daemon": 3, "auth": 4,
	"local0": 16, "local1": 17, "local2": 18, "local3": 19,
	"local4": 20, "local5": 21, "local6": 22, "local7": 23,
}

// Writer sends messages to one syslog server. It is not safe for concurrent
// use.
type Writer struct {
	network  string
	addr     string
	tls      *tls.Config
	facility int
	app      string
	hostname string
	pid      int

	conn net.Conn
}

// New returns a writer for the URL, e.g. udp://siem.lan, tcp://siem.lan:601
// or tls://siem.lan:6514?facility=local3 (default daemon). app is the
// APP-NAME of the messages. tlsConfig is used for tls://; nil checks the
// server with the system roots.
func New(rawURL, app string, tlsConfig *tls.Config) (*Writer, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" || u.Path != "" && u.Path != "/" || u.User != nil {
		return nil, ErrBadURL
	}
	port, ok := ports[u.Scheme]
	if !ok {
		return nil, ErrBadURL
	}
	if u.Port() != "" {
		port = u.Port()
	}
	facility := facilities["daemon"]
	if name := u.Query().Get("facility"); name != "" {
		facility, ok = facilities[name]
		if !ok {
			return nil, ErrBadFacility
		}
	}
	hostname, _ := os.Hostname()
	w := &Writer{
		network:  u.Scheme,
		addr:     net.JoinHostPort(u.Hostname(), port),
		facility: facility,
		app:      app,
		hostname: hostname,
		pid:      os.Getpid(),
	}
	if u.Scheme == "tls" {
		w.network = netTCP
		w.tls = &tls.Config{MinVersion: tls.VersionTLS12}
		if tlsConfig != nil {
			w.tls = tlsConfig.Clone()
		}
		if w.tls.ServerName == "" {
			w.tls.ServerName = u.Hostname()
		}
	}
	return w, nil
}

// Addr returns the address of the syslog server, for log messages.
func (w *Writer) Addr() string {
	return w.addr
}

// ServerName returns the name the TLS certificate of the server is checked
// against, empty without TLS.
func (w *Writer) ServerName() string {
	if w.tls == nil {
		return ""
	}
	return w.tls.ServerName
}

// Close closes the connection.
func (w *Writer) Close() {
	if w.conn != nil {
		_ = w.conn.Close()
		w.conn = nil
	}
}

// Message is one syslog message.
type Message struct {
	Severity int
	// Time defaults to now.
	Time time.Time
	// Hostname defaults to the name of this computer.
	Hostname string
	// MsgID is a short name of the message type, e.g. "raised".
	MsgID string
	Body  []byte
}

// Send writes one message. A broken connection is dialed again once.
func (w *Writer) Send(ctx context.Context, m Message) error {
	msg := w.Format(m)
	if w.network == netTCP {
		// Octet counting (RFC 6587, RFC 5425).
		msg = append([]byte(strconv.Itoa(len(msg))+" "), msg...)
	}
	var err error
	for attempt := 0; ; attempt++ {
		err = w.write(ctx, msg)
		if err == nil || attempt > 0 {
			return err
		}
		w.Close()
	}
}

// Format returns the RFC 5424 message, without octet counting.
func (w *Writer) Format(m Message) []byte {
	if m.Time.IsZero() {
		m.Time = time.Now()
	}
	hostname := m.Hostname
	if hostname == "" {
		hostname = w.hostname
	}
	head := fmt.Sprintf("<%d>1 %s %s %s %d %s - ", w.facility*8+m.Severity, m.Time.UTC().Format(time.RFC3339),
		headerField(hostname, 255), headerField(w.app, 48), w.pid, headerField(m.MsgID, 32))
	return append([]byte(head), m.Body...)
}

// headerField returns s as a header field: printable ASCII without spaces,
// at most n characters, "-" when empty.
func headerField(s string, n int) string {
	b := make([]byte, 0, min(len(s), n))
	for i := 0; i < len(s) && len(b) < n; i++ {
		if s[i] > ' ' && s[i] < 127 {
			b = append(b, s[i])
		}
	}
	if len(b) == 0 {
		return "-"
	}
	return string(b)
}

func (w *Writer) write(ctx context.Context, msg []byte) error {
	if w.conn != nil && w.network == netTCP && !connAlive(w.conn) {
		w.Close()
	}
	if w.conn == nil {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		dialer := &net.Dialer{}
		var conn net.Conn
		var err error
		if w.tls != nil {
			conn, err = (&tls.Dialer{NetDialer: dialer, Config: w.tls}).DialContext(ctx, w.network, w.addr)
		} else {
			conn, err = dialer.DialContext(ctx, w.network, w.addr)
		}
		if err != nil {
			return fmt.Errorf("connect to syslog %s: %w", w.addr, err)
		}
		w.conn = conn
	}
	_ = w.conn.SetWriteDeadline(time.Now().Add(timeout))
	_, err := w.conn.Write(msg)
	if err != nil {
		return fmt.Errorf("write to syslog %s: %w", w.addr, err)
	}
	return nil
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
