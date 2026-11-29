package loadtest

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/safing/portmaster/mgmt/policy"
	"github.com/safing/portmaster/mgmt/server"
)

// TestRun runs a small load against an in-process server: every enrollment,
// pull and report must succeed, and the server must show every computer
// on the current policy with a report and the block summaries stored.
func TestRun(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	// The group changed before the run: reports in the same second count.
	now := time.Now().Add(-time.Minute)
	if err := server.Init(dir, "test", []string{"127.0.0.1"}, now); err != nil { //nolint:noinlineerr // Test setup.
		t.Fatal(err)
	}
	s, err := server.Load(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Store.Close() }()
	if err = s.Store.CreateGroup("load", now); err != nil { //nolint:noinlineerr // Test setup.
		t.Fatal(err)
	}
	if err = s.Store.SetGroupBlockSummary("load", true, now); err != nil { //nolint:noinlineerr // Test setup.
		t.Fatal(err)
	}
	// Two tokens: the first is used up after 6 computers.
	tokens := make([]string, 0, 2)
	for _, uses := range []int{6, 6} {
		token, err := s.Store.CreateTokenUses("load", time.Hour, uses, now)
		if err != nil {
			t.Fatal(err)
		}
		tokens = append(tokens, token)
	}
	ts := httptest.NewUnstartedServer(s.Handler())
	ts.TLS = s.TLSConfig()
	ts.StartTLS()
	defer ts.Close()
	ms := httptest.NewServer(s.MetricsHandler())
	defer ms.Close()
	ca, err := os.ReadFile(filepath.Join(dir, server.FileCACert))
	if err != nil {
		t.Fatal(err)
	}

	res, err := Run(context.Background(), Config{
		URL: ts.URL, CA: ca, Tokens: tokens, Clients: 12, Enrollers: 4,
		Interval: 500 * time.Millisecond, Duration: 5 * time.Second,
		Blocks: policy.MaxBlocks, Apps: 50, MetricsURL: ms.URL + "/metrics", ScrapeEvery: 300 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Clients != 12 {
		t.Fatalf("enrolled %d", res.Clients)
	}
	for _, op := range []string{OpEnroll, OpPull, OpReport, OpScrape} {
		st := res.Ops[op]
		if st.Count == 0 || st.Errors != 0 {
			t.Errorf("%s: %+v", op, st)
		}
	}
	if res.Ops[OpReport].Count < 12 || res.ReportBytes < 10_000 {
		t.Fatalf("reports %d, report %d bytes", res.Ops[OpReport].Count, res.ReportBytes)
	}
	computers, err := s.Store.Computers()
	if err != nil {
		t.Fatal(err)
	}
	g, err := s.Store.Group("load")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range computers {
		if !strings.HasPrefix(c.Hostname, "load-") || server.PolicyState(c, g) != server.PolicyCurrent || c.Report == nil {
			t.Fatalf("computer %s: %s", c.Hostname, server.PolicyState(c, g))
		}
	}
	blocks, err := s.Store.Blocks(server.BlockFilter{})
	if err != nil || len(blocks) == 0 {
		t.Fatalf("no block summaries: %v", err)
	}
	// Every token is used up: further computers are refused.
	res, err = Run(context.Background(), Config{URL: ts.URL, CA: ca, Tokens: tokens, Clients: 1, Interval: time.Second, Duration: time.Millisecond})
	if err == nil || res.Ops[OpEnroll].Errors != 1 {
		t.Fatalf("used tokens: %v %+v", err, res)
	}
}
