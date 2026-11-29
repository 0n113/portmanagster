package server

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"zombiezen.com/go/sqlite"
	"zombiezen.com/go/sqlite/sqlitex"

	"github.com/safing/portmaster/mgmt/policy"
)

var (
	// ErrNotFound is returned when a group or computer does not exist.
	ErrNotFound = errors.New("not found")
	// ErrExists is returned when a group already exists.
	ErrExists = errors.New("already exists")
	// ErrBadToken is returned for an unknown, used or expired token.
	ErrBadToken = errors.New("invalid, used or expired enrollment token")
	// ErrTokenUses is returned for a number of uses out of range.
	ErrTokenUses = errors.New("the uses of a token must be")
)

const schema = `
CREATE TABLE IF NOT EXISTS meta (
	key   TEXT PRIMARY KEY,
	value INTEGER NOT NULL
);
INSERT OR IGNORE INTO meta (key, value) VALUES ('policy_seq', 1);
CREATE TABLE IF NOT EXISTS groups (
	name     TEXT PRIMARY KEY,
	settings TEXT NOT NULL DEFAULT '{}',
	locked   TEXT NOT NULL DEFAULT '[]',
	profiles TEXT NOT NULL DEFAULT '[]',
	rules    TEXT NOT NULL DEFAULT '{}',
	updated  INTEGER NOT NULL,
	block_summary INTEGER NOT NULL DEFAULT 0,
	silent_after  INTEGER NOT NULL DEFAULT 86400,
	signed         TEXT NOT NULL DEFAULT '',
	signed_version INTEGER NOT NULL DEFAULT 0,
	signed_at      INTEGER NOT NULL DEFAULT 0,
	denial_alert   INTEGER NOT NULL DEFAULT 500,
	backup_apps    TEXT NOT NULL DEFAULT '[]',
	backup_after   INTEGER NOT NULL DEFAULT 172800
);
CREATE TABLE IF NOT EXISTS tokens (
	hash    TEXT PRIMARY KEY,
	grp     TEXT NOT NULL REFERENCES groups(name),
	expires INTEGER NOT NULL,
	used    INTEGER NOT NULL DEFAULT 0,
	created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS computers (
	id           TEXT PRIMARY KEY,
	grp          TEXT NOT NULL REFERENCES groups(name),
	hostname     TEXT NOT NULL,
	os           TEXT NOT NULL,
	core_version TEXT NOT NULL,
	cert_fp      TEXT NOT NULL,
	enrolled     INTEGER NOT NULL,
	last_seen    INTEGER NOT NULL DEFAULT 0,
	revoked      INTEGER NOT NULL DEFAULT 0,
	applied_version INTEGER NOT NULL DEFAULT 0,
	last_report  INTEGER NOT NULL DEFAULT 0,
	report       TEXT NOT NULL DEFAULT '',
	moved        INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS admins (
	name      TEXT PRIMARY KEY,
	role      TEXT NOT NULL,
	handle    TEXT NOT NULL,
	totp      TEXT NOT NULL DEFAULT '',
	totp_step INTEGER NOT NULL DEFAULT 0,
	created   INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS admin_credentials (
	id      TEXT PRIMARY KEY,
	admin   TEXT NOT NULL REFERENCES admins(name) ON DELETE CASCADE,
	data    TEXT NOT NULL,
	created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS admin_setup (
	hash    TEXT PRIMARY KEY,
	admin   TEXT NOT NULL REFERENCES admins(name) ON DELETE CASCADE,
	expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
	hash      TEXT PRIMARY KEY,
	admin     TEXT NOT NULL REFERENCES admins(name) ON DELETE CASCADE,
	csrf      TEXT NOT NULL,
	created   INTEGER NOT NULL,
	last_seen INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
	id     INTEGER PRIMARY KEY AUTOINCREMENT,
	time   INTEGER NOT NULL,
	actor  TEXT NOT NULL,
	action TEXT NOT NULL,
	object TEXT NOT NULL,
	detail TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS blocks (
	computer TEXT NOT NULL REFERENCES computers(id),
	hour     INTEGER NOT NULL,
	app      TEXT NOT NULL,
	reason   TEXT NOT NULL,
	lists    TEXT NOT NULL,
	target   TEXT NOT NULL,
	inbound  INTEGER NOT NULL,
	count    INTEGER NOT NULL,
	PRIMARY KEY (computer, hour, app, reason, lists, target, inbound)
);
CREATE INDEX IF NOT EXISTS blocks_hour ON blocks (hour);
CREATE TABLE IF NOT EXISTS alerts (
	id       INTEGER PRIMARY KEY AUTOINCREMENT,
	computer TEXT NOT NULL REFERENCES computers(id),
	kind     TEXT NOT NULL,
	subject  TEXT NOT NULL,
	level    TEXT NOT NULL,
	message  TEXT NOT NULL,
	first    INTEGER NOT NULL,
	last     INTEGER NOT NULL,
	count    INTEGER NOT NULL,
	state    TEXT NOT NULL,
	acked_by TEXT NOT NULL DEFAULT '',
	acked_at INTEGER NOT NULL DEFAULT 0,
	resolved INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS alerts_open ON alerts (computer, kind, state);
CREATE INDEX IF NOT EXISTS alerts_last ON alerts (last);
CREATE TABLE IF NOT EXISTS apps (
	computer TEXT NOT NULL REFERENCES computers(id),
	id       TEXT NOT NULL,
	name     TEXT NOT NULL,
	first    INTEGER NOT NULL,
	last     INTEGER NOT NULL,
	PRIMARY KEY (computer, id)
);
CREATE TABLE IF NOT EXISTS backups (
	computer TEXT NOT NULL REFERENCES computers(id),
	entry    TEXT NOT NULL,
	target   TEXT NOT NULL,
	last     INTEGER NOT NULL,
	count    INTEGER NOT NULL,
	PRIMARY KEY (computer, entry)
);
`

// migrations add the columns of later versions to an existing database.
const tableComputers = "computers"

var migrations = []struct{ table, column, def string }{
	{"groups", "profiles", `TEXT NOT NULL DEFAULT '[]'`},
	{"groups", "rules", `TEXT NOT NULL DEFAULT '{}'`},
	{tableComputers, "applied_version", `INTEGER NOT NULL DEFAULT 0`},
	{tableComputers, "last_report", `INTEGER NOT NULL DEFAULT 0`},
	{tableComputers, "report", `TEXT NOT NULL DEFAULT ''`},
	{tableComputers, "moved", `INTEGER NOT NULL DEFAULT 0`},
	{"groups", "block_summary", `INTEGER NOT NULL DEFAULT 0`},
	{"groups", "silent_after", `INTEGER NOT NULL DEFAULT 86400`},
	{"groups", "signed", `TEXT NOT NULL DEFAULT ''`},
	{"groups", "signed_version", `INTEGER NOT NULL DEFAULT 0`},
	{"groups", "signed_at", `INTEGER NOT NULL DEFAULT 0`},
	{tableComputers, "prev_cert_fp", `TEXT NOT NULL DEFAULT ''`},
	{tableComputers, "cert_expires", `INTEGER NOT NULL DEFAULT 0`},
	{"groups", "denial_alert", `INTEGER NOT NULL DEFAULT 500`},
	{"groups", "backup_apps", `TEXT NOT NULL DEFAULT '[]'`},
	{"groups", "backup_after", `INTEGER NOT NULL DEFAULT 172800`},
	{"tokens", "uses", `INTEGER NOT NULL DEFAULT 1`},
	{"tokens", "enrolled", `INTEGER NOT NULL DEFAULT 0`},
}

// MaxTokenUses is the highest number of computers one token may enroll.
const MaxTokenUses = 1000

// Store holds the server state in SQLite. The admin commands and the
// running server open the same file; SQLite (WAL) handles the concurrency.
type Store struct {
	// CertAlert is how long before its end a client certificate that was
	// not renewed raises an alert; 0 is the package default CertAlert.
	CertAlert time.Duration

	mu   sync.Mutex
	conn *sqlite.Conn
	// sums are the block sums not yet written (see FlushBlockSums).
	sums blockSums
}

// Group is a group of computers with the same policy.
type Group struct {
	Name     string         `json:"name"`
	Settings map[string]any `json:"settings"`
	Locked   []string       `json:"locked"`
	// Profiles are profile exports (JSON) imported on every computer of
	// the group.
	Profiles []json.RawMessage `json:"profiles"`
	// Rules are the endpoint rules of the group's policy.
	Rules   *policy.Rules `json:"rules,omitempty"`
	Updated time.Time     `json:"updated"`
	// BlockSummary asks the computers of the group for a summary of their
	// blocked connections in every report.
	BlockSummary bool `json:"blockSummary,omitempty"`
	// SilentAfter is the time without contact after which a computer of
	// the group raises an alert; zero turns the alert off.
	SilentAfter time.Duration `json:"silentAfter"`
	// DenialAlert is the number of blocked connections of one app on one
	// computer within an hour that raises the denials alert; zero turns
	// the alert off.
	DenialAlert int `json:"denialAlert"`
	// BackupApps are the backup agents whose last connection the
	// computers report, "APP" or "APP@TARGET"; part of the policy.
	BackupApps []string `json:"backupApps,omitempty"`
	// BackupAfter is the time without a backup contact after which a
	// computer raises the backup alert; zero turns the alert off.
	BackupAfter time.Duration `json:"backupAfter"`
	// Signed is the published group policy signed with the offline key;
	// with offline signing, the computers get only it, and the settings
	// above are the draft for the next signing.
	Signed        []byte    `json:"-"`
	SignedVersion uint64    `json:"signedVersion,omitempty"`
	SignedAt      time.Time `json:"signedAt,omitzero"`
}

// Computer is an enrolled computer.
type Computer struct {
	ID          string `json:"id"`
	Group       string `json:"group"`
	Hostname    string `json:"hostname"`
	OS          string `json:"os"`
	CoreVersion string `json:"coreVersion"`
	CertFP      string `json:"certFingerprint"`
	// PrevCertFP is the certificate before the last renewal, accepted until
	// the computer uses the new one.
	PrevCertFP string `json:"-"`
	// CertExpires is the end of the validity of the client certificate,
	// zero for computers enrolled before it was stored.
	CertExpires time.Time `json:"certExpires,omitzero"`
	// UsedCertFP is the certificate of the current request (not stored).
	UsedCertFP string    `json:"-"`
	Enrolled   time.Time `json:"enrolled"`
	LastSeen   time.Time `json:"lastSeen,omitzero"`
	Revoked    bool      `json:"revoked"`
	// AppliedVersion is the policy version in force according to the last report.
	AppliedVersion uint64    `json:"appliedVersion,omitempty"`
	LastReport     time.Time `json:"lastReport,omitzero"`
	// Moved is the time the computer was moved to its group, zero if never.
	Moved time.Time `json:"moved,omitzero"`
	// Report is the last report of the computer, nil if none arrived yet.
	Report *policy.Report `json:"report,omitempty"`
}

// OpenStore opens or creates the database file.
func OpenStore(path string) (*Store, error) {
	conn, err := sqlite.OpenConn(path, sqlite.OpenReadWrite|sqlite.OpenCreate|sqlite.OpenWAL)
	if err != nil {
		return nil, err
	}
	conn.SetBusyTimeout(10 * time.Second)
	// The pragma has no effect inside the transaction of ExecuteScript.
	err = sqlitex.ExecuteTransient(conn, "PRAGMA foreign_keys = ON", nil)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("enable foreign keys: %w", err)
	}
	err = createSchema(conn)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("create schema: %w", err)
	}
	err = migrate(conn)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}
	err = fillBlockSums(conn)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("sum block summaries: %w", err)
	}
	return &Store{conn: conn}, nil
}

// createSchema creates the tables in a write transaction from the start: the
// script also writes, and a read transaction that starts writing fails at
// once, without the busy timeout, when the server wrote in between (e.g. a
// CLI command while the server runs).
func createSchema(conn *sqlite.Conn) error {
	return immediate(conn, func() error {
		return sqlitex.ExecuteScript(conn, schema+schemaBlockSums, nil)
	})
}

// immediate runs fn in a write transaction, begun at once and waiting for
// other writers up to the busy timeout.
func immediate(conn *sqlite.Conn, fn func() error) error {
	err := sqlitex.ExecuteTransient(conn, "BEGIN IMMEDIATE", nil)
	if err != nil {
		return err
	}
	err = fn()
	if err != nil {
		_ = sqlitex.ExecuteTransient(conn, "ROLLBACK", nil)
		return err
	}
	return sqlitex.ExecuteTransient(conn, "COMMIT", nil)
}

func migrate(conn *sqlite.Conn) error {
	for _, m := range migrations {
		var n int64
		err := sqlitex.Execute(conn, `SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, &sqlitex.ExecOptions{
			Args: []any{m.table, m.column},
			ResultFunc: func(stmt *sqlite.Stmt) error {
				n = stmt.ColumnInt64(0)
				return nil
			},
		})
		if err != nil {
			return err
		}
		if n > 0 {
			continue
		}
		// Table, column and definition are constants above.
		err = sqlitex.ExecuteTransient(conn, `ALTER TABLE `+m.table+` ADD COLUMN `+m.column+` `+m.def, nil)
		if err != nil {
			return fmt.Errorf("add %s.%s: %w", m.table, m.column, err)
		}
	}
	return nil
}

// Close closes the database.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return errors.Join(s.flushBlockSums(), s.conn.Close())
}

// PolicySeq returns the current policy sequence.
func (s *Store) PolicySeq() (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var seq int64
	err := sqlitex.Execute(s.conn, `SELECT value FROM meta WHERE key = 'policy_seq'`, &sqlitex.ExecOptions{
		ResultFunc: func(stmt *sqlite.Stmt) error {
			seq = stmt.ColumnInt64(0)
			return nil
		},
	})
	return uint64(seq), err //nolint:gosec // The sequence starts at 1 and only increases.
}

// CreateGroup creates an empty group.
func (s *Store) CreateGroup(name string, now time.Time) error {
	err := CheckGroupName(name)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.group(name)
	if err == nil {
		return fmt.Errorf("group %s: %w", name, ErrExists)
	}
	return s.exec(`INSERT INTO groups (name, updated) VALUES (?, ?)`, name, now.Unix())
}

// SetGroupPolicy replaces the settings and locked keys of a group.
func (s *Store) SetGroupPolicy(name string, settings map[string]any, locked []string, now time.Time) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if settings == nil {
		settings = map[string]any{}
	}
	if locked == nil {
		locked = []string{}
	}
	for _, key := range locked {
		if _, ok := settings[key]; !ok {
			return fmt.Errorf("%s: %w", key, ErrLockNotSet)
		}
	}
	settingsJSON, err := json.Marshal(settings)
	if err != nil {
		return err
	}
	lockedJSON, err := json.Marshal(locked)
	if err != nil {
		return err
	}

	defer sqlitex.Save(s.conn)(&err)
	err = s.exec(`UPDATE groups SET settings = ?, locked = ?, updated = ? WHERE name = ?`,
		string(settingsJSON), string(lockedJSON), now.Unix(), name)
	if err != nil {
		return err
	}
	if s.conn.Changes() == 0 {
		return fmt.Errorf("group %s: %w", name, ErrNotFound)
	}
	return s.bumpSeq()
}

// Group returns a group.
func (s *Store) Group(name string) (*Group, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.group(name)
}

// Groups returns all groups.
func (s *Store) Groups() ([]*Group, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var groups []*Group
	err := sqlitex.Execute(s.conn, `SELECT `+groupColumns+` FROM groups ORDER BY name`, &sqlitex.ExecOptions{
		ResultFunc: func(stmt *sqlite.Stmt) error {
			g, err := scanGroup(stmt)
			if err != nil {
				return err
			}
			groups = append(groups, g)
			return nil
		},
	})
	return groups, err
}

const groupColumns = `name, settings, locked, profiles, updated, rules, block_summary, silent_after, signed, signed_version, signed_at, denial_alert, backup_apps, backup_after`

func scanGroup(stmt *sqlite.Stmt) (*Group, error) {
	g := &Group{
		Name:         stmt.ColumnText(0),
		Updated:      time.Unix(stmt.ColumnInt64(4), 0).UTC(),
		BlockSummary: stmt.ColumnBool(6),
		SilentAfter:  time.Duration(stmt.ColumnInt64(7)) * time.Second,
		DenialAlert:  stmt.ColumnInt(11),
		BackupAfter:  time.Duration(stmt.ColumnInt64(13)) * time.Second,
	}
	err := json.Unmarshal([]byte(stmt.ColumnText(12)), &g.BackupApps)
	if err != nil {
		return nil, fmt.Errorf("group %s backup apps: %w", g.Name, err)
	}
	scanSigned(g, stmt, 8)
	err = json.Unmarshal([]byte(stmt.ColumnText(1)), &g.Settings)
	if err != nil {
		return nil, fmt.Errorf("group %s settings: %w", g.Name, err)
	}
	g.Rules = &policy.Rules{}
	err = json.Unmarshal([]byte(stmt.ColumnText(5)), g.Rules)
	if err != nil {
		return nil, fmt.Errorf("group %s rules: %w", g.Name, err)
	}
	if g.Rules.Empty() {
		g.Rules = nil
	}
	err = json.Unmarshal([]byte(stmt.ColumnText(3)), &g.Profiles)
	if err != nil {
		return nil, fmt.Errorf("group %s profiles: %w", g.Name, err)
	}
	err = json.Unmarshal([]byte(stmt.ColumnText(2)), &g.Locked)
	if err != nil {
		return nil, fmt.Errorf("group %s locked: %w", g.Name, err)
	}
	return g, nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// CreateToken creates a one-time enrollment token for a group. Only its hash
// is stored.
func (s *Store) CreateToken(group string, validFor time.Duration, now time.Time) (string, error) {
	return s.CreateTokenUses(group, validFor, 1, now)
}

// CreateTokenUses creates an enrollment token for a group that enrolls up
// to uses computers until it expires, e.g. for a playbook or an RMM script
// that enrolls a room of computers. Only its hash is stored.
func (s *Store) CreateTokenUses(group string, validFor time.Duration, uses int, now time.Time) (string, error) {
	if uses < 1 || uses > MaxTokenUses {
		return "", fmt.Errorf("%w: 1 to %d", ErrTokenUses, MaxTokenUses)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.group(group)
	if err != nil {
		return "", err
	}
	token, err := randomHex(24)
	if err != nil {
		return "", err
	}
	err = s.exec(`INSERT INTO tokens (hash, grp, expires, created, uses) VALUES (?, ?, ?, ?, ?)`,
		hashToken(token), group, now.Add(validFor).Unix(), now.Unix(), uses)
	if err != nil {
		return "", err
	}
	return token, nil
}

// Enroll uses the token once and records the computer; a token is used up
// when it enrolled as many computers as its uses. issue creates the client
// certificate for the new computer ID and returns its fingerprint. The
// enrollment is in the audit log with the token ID as actor.
func (s *Store) Enroll(token string, c *Computer, now time.Time, issue func(id string) (certFP string, err error)) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	defer sqlitex.Save(s.conn)(&err)
	var group, hash string
	var enrolled, uses int64
	// The right side of SET sees the values before the update.
	err = sqlitex.Execute(s.conn, `UPDATE tokens SET enrolled = enrolled + 1,
		used = CASE WHEN enrolled + 1 >= uses THEN ? ELSE 0 END
		WHERE hash = ? AND used = 0 AND expires > ? RETURNING grp, hash, enrolled, uses`, &sqlitex.ExecOptions{
		Args: []any{now.Unix(), hashToken(token), now.Unix()},
		ResultFunc: func(stmt *sqlite.Stmt) error {
			group, hash = stmt.ColumnText(0), stmt.ColumnText(1)
			enrolled, uses = stmt.ColumnInt64(2), stmt.ColumnInt64(3)
			return nil
		},
	})
	if err != nil {
		return err
	}
	if group == "" {
		return ErrBadToken
	}

	c.ID, err = randomHex(16)
	if err != nil {
		return err
	}
	c.Group = group
	c.Enrolled = now.UTC()
	c.CertFP, err = issue(c.ID)
	if err != nil {
		return err
	}
	err = s.exec(`INSERT INTO computers (id, grp, hostname, os, core_version, cert_fp, enrolled, cert_expires) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, c.Group, c.Hostname, c.OS, c.CoreVersion, c.CertFP, now.Unix(), c.CertExpires.Unix())
	if err != nil {
		return err
	}
	detail := fmt.Sprintf("%s, group %s, use %d of %d", c.Hostname, c.Group, enrolled, uses)
	// Earlier enrollments of the same host (e.g. reinstalled) can be
	// replaced on the computer page or with "computer replace".
	var same []string
	if c.Hostname != "" {
		err = sqlitex.Execute(s.conn, `SELECT id FROM computers WHERE hostname = ? AND id != ? AND revoked = 0 ORDER BY enrolled, id`, &sqlitex.ExecOptions{
			Args: []any{c.Hostname, c.ID},
			ResultFunc: func(stmt *sqlite.Stmt) error {
				same = append(same, stmt.ColumnText(0))
				return nil
			},
		})
		if err != nil {
			return err
		}
	}
	if len(same) > 0 {
		detail += ", same host name as " + strings.Join(same, " ")
	}
	err = s.exec(`INSERT INTO audit (time, actor, action, object, detail) VALUES (?, ?, ?, ?, ?)`,
		now.Unix(), "token:"+hash[:12], "computer.enroll", c.ID, detail)
	if err != nil {
		return err
	}
	return s.bumpSeq()
}

const computerColumns = `id, grp, hostname, os, core_version, cert_fp, enrolled, last_seen, revoked, applied_version, last_report, report, moved, prev_cert_fp, cert_expires`

func scanComputer(stmt *sqlite.Stmt) *Computer {
	c := &Computer{
		ID:          stmt.ColumnText(0),
		Group:       stmt.ColumnText(1),
		Hostname:    stmt.ColumnText(2),
		OS:          stmt.ColumnText(3),
		CoreVersion: stmt.ColumnText(4),
		CertFP:      stmt.ColumnText(5),
		Enrolled:    time.Unix(stmt.ColumnInt64(6), 0).UTC(),
		Revoked:     stmt.ColumnInt64(8) != 0,
		// The version is stored from a uint64 and never negative.
		AppliedVersion: uint64(stmt.ColumnInt64(9)), //nolint:gosec // See above.
	}
	if seen := stmt.ColumnInt64(7); seen > 0 {
		c.LastSeen = time.Unix(seen, 0).UTC()
	}
	if reported := stmt.ColumnInt64(10); reported > 0 {
		c.LastReport = time.Unix(reported, 0).UTC()
	}
	if moved := stmt.ColumnInt64(12); moved > 0 {
		c.Moved = time.Unix(moved, 0).UTC()
	}
	c.PrevCertFP = stmt.ColumnText(13)
	if expires := stmt.ColumnInt64(14); expires > 0 {
		c.CertExpires = time.Unix(expires, 0).UTC()
	}
	if text := stmt.ColumnText(11); text != "" {
		r := &policy.Report{}
		// A report that cannot be read is left out; it was checked when stored.
		if json.Unmarshal([]byte(text), r) == nil {
			c.Report = r
		}
	}
	return c
}

// SetGroupProfiles replaces the profiles of a group.
func (s *Store) SetGroupProfiles(name string, profiles []json.RawMessage, now time.Time) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if profiles == nil {
		profiles = []json.RawMessage{}
	}
	data, err := json.Marshal(profiles)
	if err != nil {
		return err
	}
	defer sqlitex.Save(s.conn)(&err)
	err = s.exec(`UPDATE groups SET profiles = ?, updated = ? WHERE name = ?`, string(data), now.Unix(), name)
	if err != nil {
		return err
	}
	if s.conn.Changes() == 0 {
		return fmt.Errorf("group %s: %w", name, ErrNotFound)
	}
	return s.bumpSeq()
}

// SetGroupRules replaces the endpoint rules of a group; nil removes them.
func (s *Store) SetGroupRules(name string, rules *policy.Rules, now time.Time) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rules == nil {
		rules = &policy.Rules{}
	}
	data, err := json.Marshal(rules)
	if err != nil {
		return err
	}
	defer sqlitex.Save(s.conn)(&err)
	err = s.exec(`UPDATE groups SET rules = ?, updated = ? WHERE name = ?`, string(data), now.Unix(), name)
	if err != nil {
		return err
	}
	if s.conn.Changes() == 0 {
		return fmt.Errorf("group %s: %w", name, ErrNotFound)
	}
	return s.bumpSeq()
}

// SaveReport stores the last report of a computer. The block summary is
// added to the hour of now; it and the app list are not kept with the
// report.
func (s *Store) SaveReport(id string, r *policy.Report, now time.Time) (err error) {
	stored := *r
	stored.Blocks, stored.Apps, stored.Backups = nil, nil, nil
	data, err := json.Marshal(&stored)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	defer sqlitex.Save(s.conn)(&err)
	err = s.exec(`UPDATE computers SET applied_version = ?, core_version = ?, last_report = ?, last_seen = ?, report = ? WHERE id = ?`,
		int64(r.AppliedVersion), r.CoreVersion, now.Unix(), now.Unix(), string(data), id) //nolint:gosec // Versions are far below 2^63.
	if err != nil {
		return err
	}
	if s.conn.Changes() == 0 {
		return fmt.Errorf("computer %s: %w", id, ErrNotFound)
	}
	// A computer ahead of the sequence (a server restored from an older
	// backup) would refuse the policies as a rollback: continue above it.
	err = s.exec(`UPDATE meta SET value = ? WHERE key = 'policy_seq' AND value < ?`,
		int64(r.AppliedVersion)+1, int64(r.AppliedVersion)) //nolint:gosec // See above.
	if err != nil {
		return err
	}
	err = s.addBackups(id, r.Backups, now)
	if err != nil {
		return err
	}
	return s.addBlocks(id, r.Blocks, now)
}

// Computer returns a computer.
func (s *Store) Computer(id string) (*Computer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.computer(id)
}

// Computers returns all computers.
func (s *Store) Computers() ([]*Computer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []*Computer
	err := sqlitex.Execute(s.conn, `SELECT `+computerColumns+` FROM computers ORDER BY hostname, id`, &sqlitex.ExecOptions{
		ResultFunc: func(stmt *sqlite.Stmt) error {
			list = append(list, scanComputer(stmt))
			return nil
		},
	})
	return list, err
}

// Seen records that the computer contacted the server.
func (s *Store) Seen(id string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.exec(`UPDATE computers SET last_seen = ? WHERE id = ?`, now.Unix(), id)
}

// Revoke revokes a computer; the server rejects its certificate from then on.
func (s *Store) Revoke(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.exec(`UPDATE computers SET revoked = 1 WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if s.conn.Changes() == 0 {
		return fmt.Errorf("computer %s: %w", id, ErrNotFound)
	}
	return nil
}

// computer returns a computer; the caller holds the lock.
func (s *Store) computer(id string) (*Computer, error) {
	var c *Computer
	err := sqlitex.Execute(s.conn, `SELECT `+computerColumns+` FROM computers WHERE id = ?`, &sqlitex.ExecOptions{
		Args: []any{id},
		ResultFunc: func(stmt *sqlite.Stmt) error {
			c = scanComputer(stmt)
			return nil
		},
	})
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, fmt.Errorf("computer %s: %w", id, ErrNotFound)
	}
	return c, nil
}

func (s *Store) exec(query string, args ...any) error {
	return sqlitex.Execute(s.conn, query, &sqlitex.ExecOptions{Args: args})
}

// RestoreSeqJump is added to the policy sequence after a restore. The
// computers may have applied policies of the lost server, newer than the
// backup, and refuse older versions as a rollback; a jump far above them
// makes the restored server's policies newer at once. Its own changes after
// the backup are then lost, as with any restore.
const RestoreSeqJump = 1_000_000

// Restored records a restore: the policy sequence jumps by RestoreSeqJump and
// the audit log gets server.restore.
func (s *Store) Restored(actor, detail string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.exec(`UPDATE meta SET value = value + ? WHERE key = 'policy_seq'`, RestoreSeqJump)
	if err != nil {
		return err
	}
	return s.exec(`INSERT INTO audit (time, actor, action, object, detail) VALUES (?, ?, ?, ?, ?)`,
		now.Unix(), actor, "server.restore", "server", fmt.Sprintf("%s; policy sequence +%d", detail, RestoreSeqJump))
}

// bumpSeq increases the policy sequence; every policy change gets a higher
// policy version.
func (s *Store) bumpSeq() error {
	return s.exec(`UPDATE meta SET value = value + 1 WHERE key = 'policy_seq'`)
}

func (s *Store) group(name string) (*Group, error) {
	var (
		g     *Group
		inner error
	)
	err := sqlitex.Execute(s.conn, `SELECT `+groupColumns+` FROM groups WHERE name = ?`, &sqlitex.ExecOptions{
		Args: []any{name},
		ResultFunc: func(stmt *sqlite.Stmt) error {
			g, inner = scanGroup(stmt)
			return inner
		},
	})
	if err != nil {
		return nil, err
	}
	if g == nil {
		return nil, fmt.Errorf("group %s: %w", name, ErrNotFound)
	}
	return g, nil
}
