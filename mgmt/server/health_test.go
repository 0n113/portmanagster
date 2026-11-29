package server

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func levels(checks []HealthCheck) map[string]string {
	out := make(map[string]string, len(checks))
	for _, c := range checks {
		out[c.Name] = c.Level
	}
	return out
}

func TestCheckHealth(t *testing.T) {
	t.Parallel()
	s, ts := newTestServer(t)
	now := time.Now()
	ctx := context.Background()

	checks := CheckHealth(ctx, s.Dir, HealthOptions{Now: now, URL: ts.URL})
	got := levels(checks)
	for _, name := range []string{"database", "CA", "server certificate", "client certificates", "backup", "client API"} {
		if got[name] != HealthOK {
			t.Errorf("%s: %s (%+v)", name, got[name], checks)
		}
	}
	if code, line := HealthResult(checks); code != 0 || !strings.HasPrefix(line, "OK - 6 checks passed") {
		t.Fatalf("result: %d %q", code, line)
	}

	// A backup is required but none was made: warning.
	checks = CheckHealth(ctx, s.Dir, HealthOptions{Now: now, MaxBackupAge: 24 * time.Hour})
	if code, line := HealthResult(checks); code != 1 || !strings.Contains(line, "backup: no backup recorded") {
		t.Fatalf("no backup: %d %q", code, line)
	}
	if err := s.Store.RecordBackup(now.Add(-2 * time.Hour)); err != nil { //nolint:noinlineerr // Test setup.
		t.Fatal(err)
	}
	checks = CheckHealth(ctx, s.Dir, HealthOptions{Now: now, MaxBackupAge: 24 * time.Hour})
	if code, _ := HealthResult(checks); code != 0 {
		t.Fatalf("recent backup: %+v", checks)
	}
	checks = CheckHealth(ctx, s.Dir, HealthOptions{Now: now, MaxBackupAge: time.Hour})
	if code, line := HealthResult(checks); code != 1 || !strings.Contains(line, "last backup 2h0m0s ago") {
		t.Fatalf("old backup: %d %q", code, line)
	}

	// Near the end of the server certificate: warning; after it: critical.
	srvEnd := serverEnd(t, s.Dir)
	checks = CheckHealth(ctx, s.Dir, HealthOptions{Now: srvEnd.Add(-24 * time.Hour)})
	if got := levels(checks); got["server certificate"] != HealthWarning {
		t.Fatalf("near the end: %+v", checks)
	}
	checks = CheckHealth(ctx, s.Dir, HealthOptions{Now: srvEnd.Add(time.Hour)})
	if code, line := HealthResult(checks); code != 2 || !strings.Contains(line, "server certificate: expired") {
		t.Fatalf("expired: %d %q", code, line)
	}

	// The API does not answer: critical.
	checks = CheckHealth(ctx, s.Dir, HealthOptions{Now: now, URL: "https://127.0.0.1:1", Timeout: 2 * time.Second})
	if got := levels(checks); got["client API"] != HealthCritical {
		t.Fatalf("no API: %+v", checks)
	}

	// A missing data directory: critical.
	checks = CheckHealth(ctx, t.TempDir(), HealthOptions{Now: now})
	if code, _ := HealthResult(checks); code != 2 || len(checks) != 1 {
		t.Fatalf("empty dir: %+v", checks)
	}
}

func serverEnd(t *testing.T, dir string) time.Time {
	t.Helper()
	_, srv, err := ServerCerts(dir)
	if err != nil {
		t.Fatal(err)
	}
	return srv.NotAfter
}

func TestHealthResult(t *testing.T) {
	t.Parallel()
	code, line := HealthResult([]HealthCheck{
		{Name: "a", Level: HealthOK},
		{Name: "b", Level: HealthUnknown, Message: "?"},
		{Name: "c", Level: HealthWarning, Message: "w"},
	})
	if code != 3 || line != "UNKNOWN - b: ?; c: w" {
		t.Fatalf("%d %q", code, line)
	}
}

func TestMetrics(t *testing.T) {
	t.Parallel()
	s, ts := newTestServer(t)
	now := time.Now()
	if err := s.Store.CreateGroup("office", now); err != nil { //nolint:noinlineerr // Test setup.
		t.Fatal(err)
	}
	token, err := s.Store.CreateToken("office", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, status := enroll(t, s, ts.URL, "wrong"); status != http.StatusForbidden {
		t.Fatalf("wrong token: %d", status)
	}
	client, _, status := enroll(t, s, ts.URL, token)
	if status != http.StatusOK {
		t.Fatalf("enroll: %d", status)
	}
	if _, status := getPolicy(t, s, ts.URL, client.cert); status != http.StatusOK {
		t.Fatalf("policy: %d", status)
	}
	if err = s.Store.RecordBackup(now); err != nil { //nolint:noinlineerr // Test setup.
		t.Fatal(err)
	}

	var buf bytes.Buffer
	if err = s.WriteMetrics(&buf, now); err != nil { //nolint:noinlineerr // Test call.
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"# TYPE portmanagster_computers gauge\n",
		`portmanagster_computers{group="office",state="active"} 1` + "\n",
		`portmanagster_computers_silent{group="office"} 0` + "\n",
		"portmanagster_enrollments_total 1\n",
		"portmanagster_enrollments_refused_total 1\n",
		"portmanagster_policy_pulls_total 1\n",
		"portmanagster_tokens_valid 0\n",
		"portmanagster_groups 1\n",
		`portmanagster_cert_expiry_timestamp_seconds{cert="server"}`,
		"portmanagster_last_backup_timestamp_seconds ",
		"portmanagster_database_bytes ",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, token) {
		t.Fatal("token in the metrics")
	}

	// Silent after the silent time of the group.
	buf.Reset()
	if err = s.WriteMetrics(&buf, now.Add(30*24*time.Hour)); err != nil { //nolint:noinlineerr // Test call.
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `portmanagster_computers_silent{group="office"} 1`) {
		t.Fatalf("silent:\n%s", buf.String())
	}
}

func TestLabelEscape(t *testing.T) {
	t.Parallel()
	if got := labels("g", "a\"b\\c\nd"); got != `{g="a\"b\\c\nd"}` {
		t.Fatal(got)
	}
}
