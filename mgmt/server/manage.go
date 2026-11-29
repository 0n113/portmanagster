package server

import (
	"errors"
	"fmt"
	"time"

	"zombiezen.com/go/sqlite"
	"zombiezen.com/go/sqlite/sqlitex"
)

// DeleteGroup deletes a group without computers, with its unused tokens.
// Revoked computers count too: they keep their group for the record.
func (s *Store) DeleteGroup(name string) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.group(name)
	if err != nil {
		return err
	}
	var n int64
	err = sqlitex.Execute(s.conn, `SELECT COUNT(*) FROM computers WHERE grp = ?`, &sqlitex.ExecOptions{
		Args: []any{name},
		ResultFunc: func(stmt *sqlite.Stmt) error {
			n = stmt.ColumnInt64(0)
			return nil
		},
	})
	if err != nil {
		return err
	}
	if n > 0 {
		return fmt.Errorf("group %s: %d computer(s): %w", name, n, ErrGroupInUse)
	}
	defer sqlitex.Save(s.conn)(&err)
	err = s.exec(`DELETE FROM tokens WHERE grp = ?`, name)
	if err != nil {
		return err
	}
	return s.exec(`DELETE FROM groups WHERE name = ?`, name)
}

// MoveComputer puts a computer into another group. Its next pull brings the
// policy of the new group.
func (s *Store) MoveComputer(id, group string, now time.Time) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.group(group)
	if err != nil {
		return err
	}
	var current string
	err = sqlitex.Execute(s.conn, `SELECT grp FROM computers WHERE id = ?`, &sqlitex.ExecOptions{
		Args: []any{id},
		ResultFunc: func(stmt *sqlite.Stmt) error {
			current = stmt.ColumnText(0)
			return nil
		},
	})
	switch {
	case err != nil:
		return err
	case current == "":
		return fmt.Errorf("computer %s: %w", id, ErrNotFound)
	case current == group:
		return ErrSameGroup
	}
	defer sqlitex.Save(s.conn)(&err)
	err = s.exec(`UPDATE computers SET grp = ?, moved = ? WHERE id = ?`, group, now.Unix(), id)
	if err != nil {
		return err
	}
	return s.bumpSeq()
}

// RevokeToken deletes an unused enrollment token by its ID (the start of its
// hash, see Token). It returns the group of the token.
func (s *Store) RevokeToken(id string) (group string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(id) < 8 {
		return "", fmt.Errorf("token %s: %w", id, ErrNotFound)
	}
	var (
		hash  string
		used  bool
		count int
	)
	err = sqlitex.Execute(s.conn, `SELECT hash, grp, used FROM tokens WHERE substr(hash, 1, ?) = ?`, &sqlitex.ExecOptions{
		Args: []any{len(id), id},
		ResultFunc: func(stmt *sqlite.Stmt) error {
			hash, group, used = stmt.ColumnText(0), stmt.ColumnText(1), stmt.ColumnInt64(2) != 0
			count++
			return nil
		},
	})
	switch {
	case err != nil:
		return "", err
	case count != 1:
		return "", fmt.Errorf("token %s: %w", id, ErrNotFound)
	case used:
		return "", fmt.Errorf("token %s: %w", id, ErrTokenUsed)
	}
	return group, s.exec(`DELETE FROM tokens WHERE hash = ?`, hash)
}

// ErrNotRevoked is returned when a computer that is not revoked is removed.
var ErrNotRevoked = errors.New("revoke the computer first")

// RemoveComputer deletes a revoked computer with its alerts, block
// summaries, apps and backup state, e.g. a scrapped or reinstalled one. It
// returns the removed computer. The audit log keeps its entries.
func (s *Store) RemoveComputer(id string) (c *Computer, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err = s.computer(id)
	if err != nil {
		return nil, err
	}
	if !c.Revoked {
		return nil, fmt.Errorf("computer %s: %w", id, ErrNotRevoked)
	}
	defer sqlitex.Save(s.conn)(&err)
	// The block sums keep its blocks: they happened, and they age out with
	// the retention.
	err = s.dropComputerSums(id)
	if err != nil {
		return nil, err
	}
	for _, table := range []string{"alerts", "blocks", "apps", "backups"} {
		// The table names are constants.
		err = s.exec(`DELETE FROM `+table+` WHERE computer = ?`, id)
		if err != nil {
			return nil, err
		}
	}
	err = s.exec(`DELETE FROM computers WHERE id = ?`, id)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// SameHostname returns the other computers that are not revoked and have the
// host name of c, oldest first: usually earlier enrollments of a reinstalled
// computer, which can be replaced by c (see ReplaceComputer).
func (s *Store) SameHostname(c *Computer) ([]*Computer, error) {
	if c.Hostname == "" {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []*Computer
	err := sqlitex.Execute(s.conn, `SELECT `+computerColumns+` FROM computers
		WHERE hostname = ? AND id != ? AND revoked = 0 ORDER BY enrolled, id`, &sqlitex.ExecOptions{
		Args: []any{c.Hostname, c.ID},
		ResultFunc: func(stmt *sqlite.Stmt) error {
			list = append(list, scanComputer(stmt))
			return nil
		},
	})
	return list, err
}

// ErrNotSameHost is returned when a computer is replaced by one with another
// host name, or by itself.
var ErrNotSameHost = errors.New("the computers must be two different entries with the same host name")

// ErrReplaceOlder is returned when a computer is replaced by an entry that
// was enrolled before it.
var ErrReplaceOlder = errors.New("only an older entry can be replaced by a newer one")

// ReplaceComputer revokes the computer old because the computer by took its
// place (same host name, e.g. after a reinstall). The open condition alerts
// of old are resolved at the next check; its history stays until it is
// removed.
func (s *Store) ReplaceComputer(old, by string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, err := s.computer(old)
	if err != nil {
		return err
	}
	n, err := s.computer(by)
	if err != nil {
		return err
	}
	if o.ID == n.ID || o.Hostname != n.Hostname || n.Revoked {
		return ErrNotSameHost
	}
	if n.Enrolled.Before(o.Enrolled) {
		// The arguments are swapped: the newer entry is the one in use.
		return fmt.Errorf("%w: %s was enrolled before %s", ErrReplaceOlder, by, old)
	}
	return s.exec(`UPDATE computers SET revoked = 1 WHERE id = ?`, old)
}
