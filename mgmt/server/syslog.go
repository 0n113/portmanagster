package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/safing/portmaster/mgmt/syslog"
)

const syslogApp = "portmanagster-server"

var (
	// ErrBadSyslog is returned for an invalid syslog URL.
	ErrBadSyslog = syslog.ErrBadURL
	// ErrBadFacility is returned for an unknown syslog facility.
	ErrBadFacility = syslog.ErrBadFacility
)

// Syslog sends alert events as RFC 5424 messages to a syslog server over
// UDP, TCP or TLS. The message is the JSON of the webhook.
type Syslog struct {
	w        *syslog.Writer
	minLevel string
	log      *slog.Logger
	queue    chan AlertEvent
}

// NewSyslog returns a syslog sender for the URL that sends the alerts of
// minLevel and above, e.g. udp://siem.lan, tcp://siem.lan:601 or
// tls://siem.lan:6514?facility=local3. tlsConfig is used for tls://; nil
// checks the server with the system roots.
func NewSyslog(rawURL, minLevel string, tlsConfig *tls.Config, logger *slog.Logger) (*Syslog, error) {
	w, err := syslog.New(rawURL, syslogApp, tlsConfig)
	if err != nil {
		return nil, err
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
	return &Syslog{w: w, minLevel: minLevel, log: logger, queue: make(chan AlertEvent, webhookQueue)}, nil
}

// Addr returns the address of the syslog server, for log messages.
func (l *Syslog) Addr() string {
	return l.w.Addr()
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
	l.w.Close()
}

// Send writes one event. A broken connection is dialed again once.
func (l *Syslog) Send(ctx context.Context, ev AlertEvent) error {
	now := time.Now().UTC().Truncate(time.Second)
	body, err := json.Marshal(&WebhookPayload{Event: ev.Event, Text: AlertText(ev), Alert: ev.Alert, Time: now})
	if err != nil {
		return err
	}
	return l.w.Send(ctx, syslog.Message{Severity: syslogSeverity(ev), Time: now, MsgID: ev.Event, Body: body})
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
	l.log.Error("alert syslog failed", "addr", l.Addr(), "alert", ev.Alert.ID, "event", ev.Event, "err", err)
}

// syslogSeverity maps the level of an alert to a syslog severity; resolved
// alerts are notices.
func syslogSeverity(ev AlertEvent) int {
	if ev.Event == EventResolved {
		return syslog.SeverityNotice
	}
	switch ev.Alert.Level {
	case LevelCritical:
		return syslog.SeverityCritical
	case LevelWarning:
		return syslog.SeverityWarning
	default:
		return syslog.SeverityInfo
	}
}
