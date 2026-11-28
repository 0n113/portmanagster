package managed

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/safing/portmaster/service/netquery"
)

const (
	appRestic = "restic"
	appSSH    = "ssh"
	ipBackup  = "192.0.2.10"
)

func TestSummarizeBackups(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	contacts := []netquery.AppContact{
		{App: appRestic, Domain: "backup.lan.", RemoteIP: ipBackup, Last: now.Add(-time.Minute), Count: 2},
		{App: appRestic, Domain: "s3.example.", RemoteIP: "192.0.2.20", Last: now, Count: 1},
		{App: appSSH, Domain: "git.example.", RemoteIP: "192.0.2.30", Last: now, Count: 5},
		{App: appSSH, Domain: "", RemoteIP: ipBackup, Last: now.Add(-time.Hour), Count: 1},
	}
	got := summarizeBackups([]string{"Restic", appSSH + "@" + ipBackup, "ssh@backup.lan", "borg"}, contacts)
	if len(got) != 2 {
		t.Fatalf("backups: %+v", got)
	}
	// All targets of restic; the last one names the target.
	if got[0].Entry != "Restic" || got[0].Count != 3 || got[0].Target != "s3.example" || !got[0].Last.Equal(now) {
		t.Fatalf("restic: %+v", got[0])
	}
	// ssh only to the backup server, not to git.example.
	if got[1].Entry != appSSH+"@"+ipBackup || got[1].Count != 1 || got[1].Target != ipBackup {
		t.Fatalf("ssh: %+v", got[1])
	}
	if names := backupAppNames([]string{appRestic, "ssh@a", "ssh@b"}); !slices.Equal(names, []string{appRestic, appSSH}) {
		t.Fatalf("names: %v", names)
	}
}

func TestReportBackups(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	ctx := context.Background()
	var (
		mu    sync.Mutex
		calls [][]string
	)
	last := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	e.m.contacts = func(_ context.Context, apps []string, _, _ time.Time, _ int) ([]netquery.AppContact, error) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, apps)
		return []netquery.AppContact{{App: appRestic, Domain: "backup.lan.", Last: last, Count: 4}}, nil
	}
	st, err := e.m.Enroll(ctx, e.enrollReq())
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != 0 || len(st.BackupApps) != 0 {
		t.Fatalf("backup state without agents: %d calls", len(calls))
	}

	err = e.srv.Store.SetGroupBackupApps("office", []string{appRestic}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	err = e.m.pull(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(e.m.Status().BackupApps, []string{appRestic}) || len(calls) != 1 || !slices.Equal(calls[0], []string{appRestic}) {
		t.Fatalf("status %+v, calls %v", e.m.Status().BackupApps, calls)
	}
	states, err := e.srv.Store.BackupStates("", time.Now())
	if err != nil || len(states) != 1 {
		t.Fatalf("states: %+v %v", states, err)
	}
	c := states[0].Contacts[0]
	if states[0].Due || c.Entry != appRestic || c.Target != "backup.lan" || !c.Last.Equal(last) || c.Count != 4 {
		t.Fatalf("state on the server: %+v", states[0])
	}
}
