package server

import (
	"slices"
	"testing"
	"time"

	"github.com/safing/portmaster/mgmt/policy"
)

func TestClockAndCertAlerts(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0).UTC()
	s, c := alertStore(t, now)

	report := &policy.Report{Type: policy.TypeReport, Status: statusJSON(true, true), Time: now.Add(-time.Hour)}
	c.CertExpires = now.Add(10 * 24 * time.Hour)
	events, err := s.EvaluateReport(c, report, now)
	if err != nil {
		t.Fatal(err)
	}
	got := kinds(events)
	if !slices.Contains(got, "raised:"+AlertClock) || !slices.Contains(got, "raised:"+AlertCert) {
		t.Fatalf("raised: %v", got)
	}

	report.Time = now.Add(time.Minute)
	c.CertExpires = now.Add(200 * 24 * time.Hour)
	events, err = s.EvaluateReport(c, report, now)
	if err != nil {
		t.Fatal(err)
	}
	got = kinds(events)
	if !slices.Contains(got, "resolved:"+AlertClock) || !slices.Contains(got, "resolved:"+AlertCert) {
		t.Fatalf("resolved: %v", got)
	}
}

func TestRenewCertStore(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0).UTC()
	s, c := alertStore(t, now)
	expires := now.Add(time.Hour)

	if err := s.RenewCert(c.ID, "unknown", "fp2", expires); err == nil { //nolint:noinlineerr // Table of checks.
		t.Fatal("renewal with an unknown certificate")
	}
	check := func(name, cur, prev string) {
		t.Helper()
		got, err := s.Computer(c.ID)
		if err != nil || got.CertFP != cur || got.PrevCertFP != prev {
			t.Fatalf("%s: %+v %v", name, got, err)
		}
	}
	if err := s.RenewCert(c.ID, "fp", "fp2", expires); err != nil { //nolint:noinlineerr // Table of checks.
		t.Fatal(err)
	}
	check("renewed", "fp2", "fp")
	// The answer was lost: renewing from the previous one keeps it.
	if err := s.RenewCert(c.ID, "fp", "fp3", expires); err != nil { //nolint:noinlineerr // Table of checks.
		t.Fatal(err)
	}
	check("renewed again", "fp3", "fp")
	if err := s.DropPrevCert(c.ID, "fp2"); err != nil { //nolint:noinlineerr // Table of checks.
		t.Fatal(err)
	}
	check("drop with a stale certificate", "fp3", "fp")
	if err := s.DropPrevCert(c.ID, "fp3"); err != nil { //nolint:noinlineerr // Table of checks.
		t.Fatal(err)
	}
	check("dropped", "fp3", "")
	if got, _ := s.Computer(c.ID); !got.CertExpires.Equal(expires) {
		t.Fatalf("expiry %s", got.CertExpires)
	}
}

func TestCertAlertFor(t *testing.T) {
	t.Parallel()
	if got := CertAlertFor(0); got != CertAlert {
		t.Errorf("default: %s", got)
	}
	if got := CertAlertFor(9 * time.Minute); got != 90*time.Second {
		t.Errorf("short validity: %s", got)
	}
}
