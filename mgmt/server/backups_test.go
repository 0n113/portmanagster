package server

import (
	"strings"
	"testing"
	"time"

	"github.com/safing/portmaster/mgmt/policy"
)

func TestBackupState(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0).UTC()
	s, c := alertStore(t, now)
	const (
		restic = "restic"
		borg   = "ssh@backup.lan"
	)

	// Only the backup alert here.
	_ = s.SetGroupSilentAfter(groupOffice, 0)
	// Without backup agents: no state, no alert.
	events, err := s.CheckSilent(now.Add(72 * time.Hour))
	if err != nil || len(events) != 0 {
		t.Fatalf("no agents: %v %v", kinds(events), err)
	}
	if states, _ := s.BackupStates("", now); len(states) != 0 {
		t.Fatalf("states without agents: %+v", states)
	}
	if s.SetGroupBackupApps(groupOffice, []string{"bad@"}, now) == nil {
		t.Fatal("invalid entry accepted")
	}
	seq, _ := s.PolicySeq()
	err = s.SetGroupBackupApps(groupOffice, []string{restic, borg}, now)
	if err != nil {
		t.Fatal(err)
	}
	if next, _ := s.PolicySeq(); next <= seq {
		t.Fatal("backup agents are part of the policy: the sequence must increase")
	}
	g, _ := s.Group(groupOffice)
	if g.BackupAfter != DefaultBackupAfter || len(g.BackupApps) != 2 {
		t.Fatalf("group: %+v", g)
	}

	// No contact since the enrollment: due after the threshold.
	events, _ = s.CheckSilent(now.Add(47 * time.Hour))
	if len(events) != 0 {
		t.Fatalf("before the threshold: %v", kinds(events))
	}
	report := func(at time.Time, backups ...policy.Backup) {
		t.Helper()
		err := s.SaveReport(c.ID, &policy.Report{Type: policy.TypeReport, Backups: backups}, at)
		if err != nil {
			t.Fatal(err)
		}
	}
	at := now.Add(49 * time.Hour)
	events, _ = s.CheckSilent(at)
	if len(events) != 1 || events[0].Alert.Kind != AlertBackup || !strings.Contains(events[0].Alert.Message, "since the enrollment") {
		t.Fatalf("due: %+v", events)
	}

	// A contact resolves it; the later one of two reports wins.
	last := at.Add(-time.Hour)
	report(at, policy.Backup{Entry: borg, Target: "backup.lan", Last: last, Count: 3})
	report(at, policy.Backup{Entry: borg, Target: "old.backup.lan", Last: last.Add(-time.Hour), Count: 1})
	events, _ = s.CheckSilent(at)
	if len(events) != 1 || events[0].Event != EventResolved {
		t.Fatalf("after a contact: %v", kinds(events))
	}
	states, err := s.BackupStates(groupOffice, at)
	if err != nil || len(states) != 1 {
		t.Fatalf("states: %+v %v", states, err)
	}
	st := states[0]
	if st.Due || !st.Last.Equal(last) || len(st.Contacts) != 2 || st.Contacts[0].Entry != restic || !st.Contacts[0].Last.IsZero() ||
		st.Contacts[1].Target != "backup.lan" || st.Contacts[1].Count != 4 {
		t.Fatalf("state: %+v", st)
	}

	// Due again after the threshold from the last contact, with its time.
	events, _ = s.CheckSilent(last.Add(49 * time.Hour))
	if len(events) != 1 || !strings.Contains(events[0].Alert.Message, "Last connection") {
		t.Fatalf("due again: %+v", events)
	}
	// Turning the alert off resolves it; removed entries are pruned.
	err = s.SetGroupBackupAfter(groupOffice, 0)
	if err != nil {
		t.Fatal(err)
	}
	err = s.SetGroupBackupApps(groupOffice, []string{restic}, now)
	if err != nil {
		t.Fatal(err)
	}
	events, _ = s.CheckSilent(last.Add(49 * time.Hour))
	if len(events) != 1 || events[0].Event != EventResolved {
		t.Fatalf("off: %v", kinds(events))
	}
	states, _ = s.BackupStates("", last.Add(49*time.Hour))
	if len(states) != 1 || len(states[0].Contacts) != 1 || states[0].Due {
		t.Fatalf("after removing the entry: %+v", states)
	}

	// Invalid backup states in reports.
	for _, b := range [][]policy.Backup{
		{{Entry: "", Last: now, Count: 1}},
		{{Entry: restic, Count: 1}},
		{{Entry: restic, Last: now}},
	} {
		if CheckBackups(b) == nil {
			t.Errorf("%+v accepted", b)
		}
	}
}
