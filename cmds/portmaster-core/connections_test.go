package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/safing/portmaster/mgmt/syslog"
)

type fakeNetquery struct {
	mu      sync.Mutex
	rows    []map[string]any
	queries []map[string]any
}

func (f *fakeNetquery) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	body, _ := io.ReadAll(r.Body)
	var q map[string]any
	_ = json.Unmarshal(body, &q)
	f.queries = append(f.queries, q)

	from := q["query"].(map[string]any)["started"].(map[string]any)["$ge"].(float64) //nolint:forcetypeassert
	page := int(q["page"].(float64))                                                 //nolint:forcetypeassert
	pageSize := int(q["pageSize"].(float64))                                         //nolint:forcetypeassert
	var match []map[string]any
	for _, row := range f.rows {
		t, _ := time.ParseInLocation("2006-01-02 15:04:05", row["started"].(string), time.UTC) //nolint:forcetypeassert
		if float64(t.Unix()) >= from {
			match = append(match, row)
		}
	}
	start := min(page*pageSize, len(match))
	end := min(start+pageSize, len(match))
	data, err := json.Marshal(map[string]any{"results": match[start:end]})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_, _ = w.Write(data)
}

func fakeRow(id string, started time.Time, verdict int) map[string]any {
	return map[string]any{
		"id":           id,
		"started":      started.UTC().Format("2006-01-02 15:04:05"),
		"verdict":      verdict,
		"direction":    "outbound",
		"profile":      "local/abc",
		"profile_name": "Curl",
		"domain":       "example.com.",
		"remote_ip":    "93.184.215.14",
		"remote_port":  443,
		"ip_protocol":  6,
		"extra_data": map[string]any{
			"pid":            42,
			"reason":         map[string]any{"Msg": "blocked by filter list"},
			"blockedByLists": []string{"MAL"},
		},
	}
}

func exportLines(t *testing.T, now time.Time) []ConnectionEvent {
	t.Helper()

	var buf bytes.Buffer
	err := exportConnections(context.Background(), &buf, now)
	if err != nil {
		t.Fatal(err)
	}
	var events []ConnectionEvent
	for line := range strings.SplitSeq(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		var ev ConnectionEvent
		err := json.Unmarshal([]byte(line), &ev)
		if err != nil {
			t.Fatalf("invalid line %q: %s", line, err)
		}
		events = append(events, ev)
	}
	return events
}

func ids(events []ConnectionEvent) string {
	s := make([]string, 0, len(events))
	for _, ev := range events {
		s = append(s, ev.ID)
	}
	return strings.Join(s, ",")
}

func TestExportConnectionsCursor(t *testing.T) { //nolint:paralleltest // Changes package flags.
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	fake := &fakeNetquery{rows: []map[string]any{
		fakeRow("a", now.Add(-2*time.Hour), 2),
		fakeRow("b", now.Add(-30*time.Minute), 3),
		fakeRow("c", now.Add(-10*time.Second), 2),
	}}
	srv := httptest.NewServer(fake)
	defer srv.Close()

	oldAPI, oldCursor, oldSince := syncAPIAddress, connCursor, connSince
	defer func() { syncAPIAddress, connCursor, connSince = oldAPI, oldCursor, oldSince }()
	syncAPIAddress = strings.TrimPrefix(srv.URL, "http://")
	connCursor = filepath.Join(t.TempDir(), "cursor.json")
	connSince = time.Hour

	// First run: --since applies.
	got := exportLines(t, now)
	if ids(got) != "b,c" {
		t.Fatalf("first run exported %q, want b,c", ids(got))
	}
	if ev := got[0]; ev.Verdict != "blocked" || ev.Reason != "blocked by filter list" ||
		ev.FilterLists[0] != "MAL" || ev.PID != 42 || ev.Time != now.Add(-30*time.Minute).Format(time.RFC3339) {
		t.Errorf("unexpected event: %+v", ev)
	}

	// Second run: nothing new.
	if got := exportLines(t, now.Add(time.Minute)); len(got) != 0 {
		t.Fatalf("second run exported %q, want nothing", ids(got))
	}

	// A connection saved late with an earlier start, within the overlap, and a new one.
	fake.mu.Lock()
	fake.rows = append(fake.rows,
		fakeRow("late", now.Add(-60*time.Second), 2),
		fakeRow("d", now.Add(30*time.Second), 4),
	)
	fake.mu.Unlock()
	got = exportLines(t, now.Add(2*time.Minute))
	if ids(got) != "late,d" {
		t.Fatalf("third run exported %q, want late,d", ids(got))
	}
}

func TestExportConnectionsPaging(t *testing.T) { //nolint:paralleltest // Changes package flags.
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	fake := &fakeNetquery{}
	for i := range connectionsPageSize + 5 {
		fake.rows = append(fake.rows, fakeRow("r"+time.Duration(i).String(), now.Add(-time.Minute), 2))
	}
	srv := httptest.NewServer(fake)
	defer srv.Close()

	oldAPI, oldCursor, oldLimit := syncAPIAddress, connCursor, connLimit
	defer func() { syncAPIAddress, connCursor, connLimit = oldAPI, oldCursor, oldLimit }()
	syncAPIAddress = strings.TrimPrefix(srv.URL, "http://")
	connCursor = ""

	connLimit = 100000
	if got := exportLines(t, now); len(got) != connectionsPageSize+5 {
		t.Errorf("exported %d, want %d", len(got), connectionsPageSize+5)
	}
	connLimit = 10
	if got := exportLines(t, now); len(got) != 10 {
		t.Errorf("with --limit 10 exported %d", len(got))
	}
}

func TestConnectionCursorPrune(t *testing.T) {
	t.Parallel()

	c := &connectionCursor{}
	c.add("old", 1000)
	c.add("new", 1000+cursorOverlap+5)
	c.prune()
	if _, ok := c.Seen["old"]; ok {
		t.Error("old entry was not pruned")
	}
	if _, ok := c.Seen["new"]; !ok || c.Started != 1000+cursorOverlap+5 {
		t.Errorf("unexpected cursor: %+v", c)
	}
}

// failingSender keeps the messages and fails after n.
type failingSender struct {
	n    int
	msgs []syslog.Message
}

var errSendFailed = errors.New("send failed")

func (f *failingSender) Send(_ context.Context, m syslog.Message) error {
	if len(f.msgs) >= f.n {
		return errSendFailed
	}
	f.msgs = append(f.msgs, m)
	return nil
}

func TestSendConnectionsSyslog(t *testing.T) { //nolint:paralleltest // Changes package flags.
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	fake := &fakeNetquery{rows: []map[string]any{
		fakeRow("a", now.Add(-3*time.Minute), 2),
		fakeRow("b", now.Add(-2*time.Minute), 3),
		fakeRow("c", now.Add(-time.Minute), 2),
	}}
	srv := httptest.NewServer(fake)
	defer srv.Close()

	oldAPI, oldCursor, oldSince := syncAPIAddress, connCursor, connSince
	defer func() { syncAPIAddress, connCursor, connSince = oldAPI, oldCursor, oldSince }()
	syncAPIAddress = strings.TrimPrefix(srv.URL, "http://")
	connCursor = filepath.Join(t.TempDir(), "cursor.json")
	connSince = time.Hour

	// Two messages are sent, the third fails.
	f := &failingSender{n: 2}
	err := sendConnections(context.Background(), f, now)
	if !errors.Is(err, errSendFailed) || len(f.msgs) != 2 {
		t.Fatalf("sent %d: %v", len(f.msgs), err)
	}
	m := f.msgs[1]
	var ev ConnectionEvent
	err = json.Unmarshal(m.Body, &ev)
	if err != nil || ev.ID != "b" || ev.Verdict != "blocked" || m.MsgID != "connection" ||
		!m.Time.Equal(now.Add(-2*time.Minute)) || m.Hostname != ev.Host || m.Severity != syslog.SeverityWarning {
		t.Fatalf("message %+v, event %+v: %v", m, ev, err)
	}

	// The next run sends only the connection that failed.
	f = &failingSender{n: 10}
	err = sendConnections(context.Background(), f, now.Add(time.Minute))
	if err != nil || len(f.msgs) != 1 || !strings.Contains(string(f.msgs[0].Body), `"id":"c"`) {
		t.Fatalf("second run sent %d: %v", len(f.msgs), err)
	}
}

func TestSendConnectionsTCP(t *testing.T) { //nolint:paralleltest // Changes package flags.
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	fake := &fakeNetquery{rows: []map[string]any{fakeRow("a", now.Add(-time.Minute), 3)}}
	srv := httptest.NewServer(fake)
	defer srv.Close()

	oldAPI, oldCursor := syncAPIAddress, connCursor
	defer func() { syncAPIAddress, connCursor = oldAPI, oldCursor }()
	syncAPIAddress = strings.TrimPrefix(srv.URL, "http://")
	connCursor = ""

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	got := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		data, _ := io.ReadAll(conn)
		got <- string(data)
	}()
	w, err := connectionSyslog("tcp://"+ln.Addr().String()+"?facility=local4", "")
	if err != nil {
		t.Fatal(err)
	}
	err = sendConnections(context.Background(), w, now)
	w.Close()
	if err != nil {
		t.Fatal(err)
	}
	// Octet counting, local4 (20) * 8 + warning (4), as the connection is
	// on a filter list.
	size, msg, _ := strings.Cut(<-got, " ")
	if strconv.Itoa(len(msg)) != size || !strings.HasPrefix(msg, "<164>1 "+now.Add(-time.Minute).Format(time.RFC3339)+" ") {
		t.Fatalf("message %s %q", size, msg)
	}
	fields := strings.SplitN(msg, " ", 8)
	if fields[3] != "portmaster" || fields[5] != "connection" || !strings.HasPrefix(fields[7], `{"time":`) {
		t.Fatalf("message %q", msg)
	}
}

func TestConnectionSeverity(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		ev   ConnectionEvent
		want int
	}{
		{ConnectionEvent{Verdict: "accepted"}, syslog.SeverityInfo},
		{ConnectionEvent{Verdict: "blocked"}, syslog.SeverityNotice},
		{ConnectionEvent{Verdict: "dropped"}, syslog.SeverityNotice},
		{ConnectionEvent{Verdict: "blocked", FilterLists: []string{"MAL"}}, syslog.SeverityWarning},
	} {
		if got := connectionSeverity(&tc.ev); got != tc.want {
			t.Errorf("%+v: %d, want %d", tc.ev, got, tc.want)
		}
	}
	_, err := connectionSyslog("tls://siem.lan", filepath.Join(t.TempDir(), "missing.pem"))
	if err == nil {
		t.Error("missing CA file accepted")
	}
}
