package server

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"zombiezen.com/go/sqlite"
	"zombiezen.com/go/sqlite/sqlitex"
)

// apiCounters count the requests of the client API since the start.
type apiCounters struct {
	enrollments   atomic.Int64
	enrollRefused atomic.Int64
	pulls         atomic.Int64
	reports       atomic.Int64
	denied        atomic.Int64
}

// metricsWriter writes the Prometheus text format (version 0.0.4).
type metricsWriter struct {
	w   *bufio.Writer
	err error
}

func (m *metricsWriter) metric(name, kind, help string, samples ...sample) {
	if m.err != nil {
		return
	}
	_, m.err = fmt.Fprintf(m.w, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind)
	for _, s := range samples {
		if m.err != nil {
			return
		}
		_, m.err = fmt.Fprintf(m.w, "%s%s %s\n", name, s.labels, strconv.FormatFloat(s.value, 'f', -1, 64))
	}
}

type sample struct {
	labels string
	value  float64
}

// labels formats label pairs ("name", "value", ...) with escaped values.
func labels(pairs ...string) string {
	parts := make([]string, 0, len(pairs)/2)
	for i := 0; i+1 < len(pairs); i += 2 {
		v := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(pairs[i+1])
		parts = append(parts, pairs[i]+`="`+v+`"`)
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func one(v float64) []sample { return []sample{{value: v}} }

// WriteMetrics writes the metrics of the server in the Prometheus text
// format: computers by state, policy state and group, open alerts by kind
// and level, valid tokens, the requests of the client API since the start,
// the size of the database, the end of the CA and server certificate and the
// time of the last backup.
func (s *Server) WriteMetrics(w io.Writer, now time.Time) error {
	computers, err := s.Store.Computers()
	if err != nil {
		return err
	}
	groups, err := s.Store.Groups()
	if err != nil {
		return err
	}
	byName := make(map[string]*Group, len(groups))
	for _, g := range groups {
		byName[g.Name] = g
	}

	type groupState struct{ group, state string }
	states := map[groupState]int{}
	policies := map[groupState]int{}
	silent := map[string]int{}
	certsDue := 0
	for _, c := range computers {
		state := "active"
		if c.Revoked {
			state = "revoked"
		}
		states[groupState{c.Group, state}]++
		if c.Revoked {
			continue
		}
		g := byName[c.Group]
		policies[groupState{c.Group, PolicyState(c, g)}]++
		limit := SilentAfter
		if g != nil {
			limit = g.SilentAfter
		}
		if limit > 0 && now.Sub(LastContact(c)) > limit {
			silent[c.Group]++
		}
		if !c.CertExpires.IsZero() && c.CertExpires.Sub(now) < s.Store.certAlert() {
			certsDue++
		}
	}
	sorted := func(m map[groupState]int, name string) []sample {
		keys := make([]groupState, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, func(a, b groupState) int {
			return strings.Compare(a.group+"\x00"+a.state, b.group+"\x00"+b.state)
		})
		out := make([]sample, 0, len(keys))
		for _, k := range keys {
			out = append(out, sample{labels("group", k.group, name, k.state), float64(m[k])})
		}
		return out
	}
	silentSamples := make([]sample, 0, len(groups))
	for _, g := range groups {
		silentSamples = append(silentSamples, sample{labels("group", g.Name), float64(silent[g.Name])})
	}

	alerts, err := s.Store.openAlertCounts()
	if err != nil {
		return err
	}
	tokens, err := s.Store.Tokens()
	if err != nil {
		return err
	}
	validTokens := 0
	for _, t := range tokens {
		if t.Status(now) == "valid" {
			validTokens++
		}
	}
	lastBackup, err := s.Store.LastBackup()
	if err != nil {
		return err
	}

	bw := bufio.NewWriter(w)
	m := &metricsWriter{w: bw}
	m.metric("portmanagster_computers", "gauge", "Enrolled computers by group and state (active, revoked).", sorted(states, "state")...)
	m.metric("portmanagster_computers_policy", "gauge",
		"Active computers by group and policy state (current, pending, error, no report).", sorted(policies, "policy")...)
	m.metric("portmanagster_computers_silent", "gauge", "Active computers without contact for the silent time of their group.", silentSamples...)
	m.metric("portmanagster_client_certs_due", "gauge", "Active computers whose certificate ends soon and was not renewed.", one(float64(certsDue))...)
	m.metric("portmanagster_alerts_open", "gauge", "Open (new or acknowledged) alerts by kind and level.", alerts...)
	m.metric("portmanagster_groups", "gauge", "Groups.", one(float64(len(groups)))...)
	m.metric("portmanagster_tokens_valid", "gauge", "Enrollment tokens that are not used up or expired.", one(float64(validTokens))...)
	m.metric("portmanagster_enrollments_total", "counter", "Enrollments since the start of the server.", one(float64(s.counters.enrollments.Load()))...)
	m.metric("portmanagster_enrollments_refused_total", "counter", "Enrollments with an invalid, used or expired token since the start.",
		one(float64(s.counters.enrollRefused.Load()))...)
	m.metric("portmanagster_policy_pulls_total", "counter", "Policies served since the start.", one(float64(s.counters.pulls.Load()))...)
	m.metric("portmanagster_reports_total", "counter", "Reports stored since the start.", one(float64(s.counters.reports.Load()))...)
	m.metric("portmanagster_requests_denied_total", "counter", "Pulls and reports refused (unknown, revoked or wrong certificate) since the start.",
		one(float64(s.counters.denied.Load()))...)
	m.metric("portmanagster_database_bytes", "gauge", "Size of the database with its write-ahead log.", one(float64(dbSize(s.Dir)))...)
	if ca, srv, err := ServerCerts(s.Dir); err == nil { //nolint:noinlineerr // Optional metrics.
		m.metric("portmanagster_cert_expiry_timestamp_seconds", "gauge", "End of the validity of the CA and the server certificate.",
			sample{labels("cert", "ca"), float64(ca.NotAfter.Unix())}, sample{labels("cert", "server"), float64(srv.NotAfter.Unix())})
	}
	if !lastBackup.IsZero() {
		m.metric("portmanagster_last_backup_timestamp_seconds", "gauge", "Time of the last backup create.", one(float64(lastBackup.Unix()))...)
	}
	if m.err != nil {
		return m.err
	}
	return bw.Flush()
}

// dbSize returns the size of the database files.
func dbSize(dir string) int64 {
	var n int64
	for _, suffix := range []string{"", "-wal"} {
		fi, err := os.Stat(filepath.Join(dir, FileDB+suffix))
		if err == nil {
			n += fi.Size()
		}
	}
	return n
}

// openAlertCounts counts the open alerts by kind and level.
func (s *Store) openAlertCounts() ([]sample, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []sample
	err := sqlitex.Execute(s.conn, `SELECT kind, level, COUNT(*) FROM alerts WHERE state IN (?, ?) GROUP BY kind, level ORDER BY kind, level`,
		&sqlitex.ExecOptions{
			Args: []any{StateNew, StateAcknowledged},
			ResultFunc: func(stmt *sqlite.Stmt) error {
				out = append(out, sample{labels("kind", stmt.ColumnText(0), "level", stmt.ColumnText(1)), float64(stmt.ColumnInt64(2))})
				return nil
			},
		})
	return out, err
}

// MetricsHandler serves the metrics at /metrics.
func (s *Server) MetricsHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		err := s.WriteMetrics(w, s.Now())
		if err != nil {
			s.Log.Error("metrics", "err", err)
		}
	})
	return mux
}

// ServeMetrics serves the metrics over plain HTTP until ctx ends. The
// metrics hold no secrets but tell the size and state of the network: listen
// on localhost or an internal address only.
func (s *Server) ServeMetrics(ctx context.Context, addr string) error {
	srv := &http.Server{Addr: addr, Handler: s.MetricsHandler(), ReadHeaderTimeout: 10 * time.Second}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
