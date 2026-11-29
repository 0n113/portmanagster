package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"zombiezen.com/go/sqlite"
	"zombiezen.com/go/sqlite/sqlitex"

	"github.com/safing/portmaster/mgmt/policy"
)

// DefaultBackupAfter is the backup threshold of new groups.
const DefaultBackupAfter = 48 * time.Hour

// ErrBadBackups is returned for an invalid backup state in a report.
var ErrBadBackups = errors.New("invalid backup state")

// SetGroupBackupApps sets the backup agents of a group; the computers get
// them with the next policy.
func (s *Store) SetGroupBackupApps(name string, entries []string, now time.Time) (err error) {
	err = policy.CheckBackupApps(entries)
	if err != nil {
		return err
	}
	if entries == nil {
		entries = []string{}
	}
	data, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	defer sqlitex.Save(s.conn)(&err)
	err = s.exec(`UPDATE groups SET backup_apps = ?, updated = ? WHERE name = ?`, string(data), now.Unix(), name)
	if err != nil {
		return err
	}
	if s.conn.Changes() == 0 {
		return fmt.Errorf("group %s: %w", name, ErrNotFound)
	}
	return s.bumpSeq()
}

// SetGroupBackupAfter sets the backup threshold of a group; zero turns the
// backup alert off. It is not part of the policy.
func (s *Store) SetGroupBackupAfter(name string, d time.Duration) error {
	d = max(d, 0)
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.exec(`UPDATE groups SET backup_after = ? WHERE name = ?`, int64(d/time.Second), name)
	if err != nil {
		return err
	}
	if s.conn.Changes() == 0 {
		return fmt.Errorf("group %s: %w", name, ErrNotFound)
	}
	return nil
}

// CheckBackups checks the backup state of a report.
func CheckBackups(backups []policy.Backup) error {
	if len(backups) > policy.MaxBackupApps {
		return fmt.Errorf("%w: %d entries", ErrBadBackups, len(backups))
	}
	for _, b := range backups {
		if b.Entry == "" || b.Last.IsZero() || b.Count <= 0 || len(b.Entry) > 255 || len(b.Target) > 255 {
			return fmt.Errorf("%w: entry %q", ErrBadBackups, b.Entry)
		}
	}
	return nil
}

// addBackups keeps the last contact of every entry. A time in the future of
// the server counts as now. The caller holds the lock.
func (s *Store) addBackups(computer string, backups []policy.Backup, now time.Time) error {
	for _, b := range backups {
		last := min(b.Last.Unix(), now.Unix())
		err := s.exec(`INSERT INTO backups (computer, entry, target, last, count) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (computer, entry) DO UPDATE SET
				target = CASE WHEN excluded.last >= last THEN excluded.target ELSE target END,
				last = MAX(last, excluded.last), count = count + excluded.count`,
			computer, b.Entry, b.Target, last, b.Count)
		if err != nil {
			return err
		}
	}
	return nil
}

// BackupContact is the last connection of a backup agent of a computer.
type BackupContact struct {
	Entry  string    `json:"entry"`
	Target string    `json:"target,omitempty"`
	Last   time.Time `json:"last,omitzero"`
	// Count is the number of connections reported so far.
	Count int64 `json:"count"`
}

// BackupState is the backup state of a computer of a group with backup
// agents.
type BackupState struct {
	Computer string `json:"computer"`
	Hostname string `json:"hostname"`
	Group    string `json:"group"`
	// Contacts has one entry per backup agent of the group, without a time
	// when it had no connection yet.
	Contacts []BackupContact `json:"contacts"`
	// Last is the latest contact of all agents, zero without one.
	Last time.Time `json:"last,omitzero"`
	// Due is set when the last contact (or, without one, the enrollment)
	// is older than the threshold of the group.
	Due bool `json:"due"`
}

// backupDue tells whether a computer had no backup contact for longer than
// after, counting from the enrollment if it never had one.
func backupDue(c *Computer, last time.Time, after time.Duration, now time.Time) bool {
	if after <= 0 {
		return false
	}
	if last.IsZero() {
		last = c.Enrolled
	}
	return now.Sub(last) > after
}

// BackupStates returns the backup state of the active computers of the
// groups with backup agents, or of one group.
func (s *Store) BackupStates(group string, now time.Time) ([]*BackupState, error) {
	groups, err := s.Groups()
	if err != nil {
		return nil, err
	}
	computers, err := s.Computers()
	if err != nil {
		return nil, err
	}
	byName := make(map[string]*Group, len(groups))
	for _, g := range groups {
		byName[g.Name] = g
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var states []*BackupState
	for _, c := range computers {
		g := byName[c.Group]
		if c.Revoked || g == nil || len(g.BackupApps) == 0 || group != "" && c.Group != group {
			continue
		}
		st, err := s.backupState(c, g, now)
		if err != nil {
			return nil, err
		}
		states = append(states, st)
	}
	return states, nil
}

// backupState returns the state of a computer. The caller holds the lock.
func (s *Store) backupState(c *Computer, g *Group, now time.Time) (*BackupState, error) {
	known := map[string]BackupContact{}
	err := sqlitex.Execute(s.conn, `SELECT entry, target, last, count FROM backups WHERE computer = ?`, &sqlitex.ExecOptions{
		Args: []any{c.ID},
		ResultFunc: func(stmt *sqlite.Stmt) error {
			known[stmt.ColumnText(0)] = BackupContact{
				Entry:  stmt.ColumnText(0),
				Target: stmt.ColumnText(1),
				Last:   time.Unix(stmt.ColumnInt64(2), 0).UTC(),
				Count:  stmt.ColumnInt64(3),
			}
			return nil
		},
	})
	if err != nil {
		return nil, err
	}
	st := &BackupState{Computer: c.ID, Hostname: c.Hostname, Group: c.Group}
	for _, e := range g.BackupApps {
		contact, ok := known[e]
		if !ok {
			contact = BackupContact{Entry: e}
		}
		st.Contacts = append(st.Contacts, contact)
		if contact.Last.After(st.Last) {
			st.Last = contact.Last
		}
	}
	st.Due = backupDue(c, st.Last, g.BackupAfter, now)
	return st, nil
}

// checkBackupAlert raises or resolves the backup alert of a computer. The
// caller holds the lock.
func (s *Store) checkBackupAlert(events []AlertEvent, c *Computer, g *Group, now time.Time) ([]AlertEvent, error) {
	if g == nil || len(g.BackupApps) == 0 || g.BackupAfter <= 0 {
		return s.condition(events, false, c.ID, AlertBackup, LevelWarning, "", now)
	}
	st, err := s.backupState(c, g, now)
	if err != nil {
		return nil, err
	}
	agents := strings.Join(g.BackupApps, ", ")
	var msg string
	if st.Last.IsZero() {
		msg = fmt.Sprintf("No connection of the backup agents (%s) since the enrollment on %s.",
			agents, c.Enrolled.UTC().Format(time.DateOnly))
	} else {
		msg = fmt.Sprintf("Last connection of the backup agents (%s) on %s (%s ago).",
			agents, st.Last.Format("2006-01-02 15:04 MST"), now.Sub(st.Last).Truncate(time.Minute))
	}
	return s.condition(events, st.Due, c.ID, AlertBackup, LevelWarning, msg, now)
}

// pruneBackups deletes the contacts of entries a group no longer has. The
// caller holds the lock.
func (s *Store) pruneBackups(c *Computer, g *Group) error {
	var stale []string
	err := sqlitex.Execute(s.conn, `SELECT entry FROM backups WHERE computer = ?`, &sqlitex.ExecOptions{
		Args: []any{c.ID},
		ResultFunc: func(stmt *sqlite.Stmt) error {
			if g == nil || !slices.Contains(g.BackupApps, stmt.ColumnText(0)) {
				stale = append(stale, stmt.ColumnText(0))
			}
			return nil
		},
	})
	if err != nil {
		return err
	}
	for _, e := range stale {
		err = s.exec(`DELETE FROM backups WHERE computer = ? AND entry = ?`, c.ID, e)
		if err != nil {
			return err
		}
	}
	return nil
}
