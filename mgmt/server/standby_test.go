package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/safing/jess"

	"github.com/safing/portmaster/mgmt/policy"
)

// TestWarmStandby fails over from a primary server to a standby restored from
// the primary's backup: the client keeps its certificate and pinned keys,
// accepts the standby's policy at once although it applied a newer one from
// the primary, and the standby raises no silent alerts in its start grace.
func TestWarmStandby(t *testing.T) {
	t.Parallel()
	primary, pts := newTestServer(t)
	now := time.Now()
	if err := primary.Store.CreateGroup(groupOffice, now); err != nil { //nolint:noinlineerr // Test setup.
		t.Fatal(err)
	}
	if err := primary.Store.SetGroupSilentAfter(groupOffice, time.Hour); err != nil { //nolint:noinlineerr // Test setup.
		t.Fatal(err)
	}
	token, err := primary.Store.CreateToken(groupOffice, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	client, er, status := enroll(t, primary, pts.URL, token)
	if status != http.StatusOK {
		t.Fatalf("enroll: %d", status)
	}
	pub, err := jess.RecipientFromTextFormat(er.PolicyKey)
	if err != nil {
		t.Fatal(err)
	}
	pull := func(s *Server, url string) *policy.Policy {
		t.Helper()
		data, status := getPolicy(t, s, url, client.cert)
		if status != http.StatusOK {
			t.Fatalf("pull: %d %s", status, data)
		}
		p, err := policy.Verify(data, pub, er.ComputerID)
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		return p
	}

	// The nightly backup, then changes on the primary the client applies.
	var backup bytes.Buffer
	if _, err = Backup(primary.Dir, &backup, now); err != nil { //nolint:noinlineerr // Test step.
		t.Fatal(err)
	}
	for i := range 3 {
		err = primary.Store.SetGroupPolicy(groupOffice, map[string]any{keyAskTimeout: 40 + i}, nil, now)
		if err != nil {
			t.Fatal(err)
		}
	}
	applied := pull(primary, pts.URL).Version

	// The primary is lost; the standby restores the backup and takes over
	// its address (here: the same certificate, a new listener).
	pts.Close()
	dir := filepath.Join(t.TempDir(), "standby")
	if _, err = Restore(bytes.NewReader(backup.Bytes()), dir); err != nil { //nolint:noinlineerr // Test step.
		t.Fatal(err)
	}
	standby, err := Load(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = standby.Store.Close() }()
	if err = standby.Store.Restored("cli", "test", now); err != nil { //nolint:noinlineerr // Test step.
		t.Fatal(err)
	}
	sts := httptest.NewUnstartedServer(standby.Handler())
	sts.TLS = standby.TLSConfig()
	sts.StartTLS()
	defer sts.Close()

	// Two hours later: the computer looks silent, but not in the grace.
	later := now.Add(2 * time.Hour)
	standby.Now = func() time.Time { return later }
	standby.Started = later
	if err = standby.CheckSilent(); err != nil { //nolint:noinlineerr // Test step.
		t.Fatal(err)
	}
	if alerts, _ := standby.Store.Alerts(AlertFilter{}); len(alerts) != 0 {
		t.Fatalf("alerts in the start grace: %+v", alerts)
	}

	// The first pull from the standby is newer than the applied one: no
	// rollback, and the content is the one of the backup.
	p := pull(standby, sts.URL)
	if err = policy.CheckVersion(p, applied); err != nil { //nolint:noinlineerr // The check of the client.
		t.Fatalf("standby policy refused: %v", err)
	}
	if _, ok := p.Settings[keyAskTimeout]; ok {
		t.Fatalf("standby policy has changes after the backup: %+v", p.Settings)
	}
	log, _ := standby.Store.AuditLog(time.Time{}, 1)
	if len(log) != 1 || log[0].Action != "server.restore" {
		t.Fatalf("audit: %+v", log)
	}

	// After the grace the contact of the pull counts: no silent alert.
	later = later.Add(StartGrace + time.Minute)
	if err = standby.CheckSilent(); err != nil { //nolint:noinlineerr // Test step.
		t.Fatal(err)
	}
	if alerts, _ := standby.Store.Alerts(AlertFilter{}); len(alerts) != 0 {
		t.Fatalf("alerts after the grace: %+v", alerts)
	}
}
