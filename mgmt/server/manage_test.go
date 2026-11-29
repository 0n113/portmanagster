package server

import (
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestDeleteMoveRevokeToken(t *testing.T) {
	t.Parallel()
	s, err := OpenStore(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	now := time.Unix(1_800_000_000, 0)
	for _, g := range []string{"a", "b"} {
		err = s.CreateGroup(g, now)
		if err != nil {
			t.Fatal(err)
		}
	}
	if !errors.Is(s.CreateGroup(" bad", now), ErrBadGroupName) || !errors.Is(s.CreateGroup("", now), ErrBadGroupName) {
		t.Fatal("bad group names must be refused")
	}
	token, _ := s.CreateToken("a", time.Hour, now)
	c := &Computer{Hostname: "h", OS: "linux"}
	err = s.Enroll(token, c, now, func(string) (string, error) { return "fp", nil })
	if err != nil {
		t.Fatal(err)
	}

	// Move.
	seq, _ := s.PolicySeq()
	err = s.MoveComputer(c.ID, "b", now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	moved, _ := s.Computer(c.ID)
	seq2, _ := s.PolicySeq()
	if moved.Group != "b" || !moved.Moved.Equal(now.Add(time.Minute)) || seq2 <= seq {
		t.Fatalf("moved: %+v, seq %d -> %d", moved, seq, seq2)
	}
	if !errors.Is(s.MoveComputer(c.ID, "b", now), ErrSameGroup) || !errors.Is(s.MoveComputer(c.ID, "x", now), ErrNotFound) ||
		!errors.Is(s.MoveComputer("x", "a", now), ErrNotFound) {
		t.Fatal("move errors")
	}

	// Delete: a group with a computer (even revoked) stays; an empty one goes
	// with its tokens.
	err = s.Revoke(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(s.DeleteGroup("b"), ErrGroupInUse) {
		t.Fatal("a group with a revoked computer must not be deleted")
	}
	_, err = s.CreateToken("a", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	err = s.DeleteGroup("a")
	if err != nil {
		t.Fatal(err)
	}
	tokens, _ := s.Tokens()
	if len(tokens) != 0 {
		t.Fatalf("tokens of the deleted group: %d", len(tokens))
	}
	if !errors.Is(s.DeleteGroup("a"), ErrNotFound) {
		t.Fatal("deleting a missing group must fail")
	}

	// Revoke tokens by ID.
	_, _ = s.CreateToken("b", time.Hour, now)
	tokens, _ = s.Tokens()
	if _, err := s.RevokeToken(tokens[0].ID[:4]); !errors.Is(err, ErrNotFound) { //nolint:noinlineerr // Test.
		t.Fatal("a too short ID must be refused")
	}
	group, err := s.RevokeToken(tokens[0].ID)
	if err != nil || group != "b" {
		t.Fatalf("revoke token: %s %v", group, err)
	}
	if _, err := s.RevokeToken(tokens[0].ID); !errors.Is(err, ErrNotFound) { //nolint:noinlineerr // Test.
		t.Fatal("revoking twice must fail")
	}
}

const keyAskTimeout = "filter/askTimeout"

func TestParse(t *testing.T) {
	t.Parallel()
	settings, err := ParseSettings([]byte("type: settings\nconfig:\n  filter:\n    askTimeout: 33\n    lists: [MAL]\n"))
	if err != nil {
		t.Fatal(err)
	}
	data, err := SettingsYAML(settings)
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParseSettings(data)
	if err != nil || !reflect.DeepEqual(settings, again) {
		t.Fatalf("round trip: %v %v\n%s", again, err, data)
	}
	if !reflect.DeepEqual(SortedKeys(settings), []string{keyAskTimeout, "filter/lists"}) {
		t.Fatal("sorted keys")
	}
	rules, err := RulesFromLines("- a.example\n\n# note\n  + b.example  \n", "")
	if err != nil || !reflect.DeepEqual(rules.Endpoints, []string{"- a.example", "+ b.example"}) || len(rules.ServiceEndpoints) != 0 {
		t.Fatalf("rules: %+v %v", rules, err)
	}
	if rules, err := RulesFromLines("", " \n"); rules != nil || err != nil { //nolint:noinlineerr // Test.
		t.Fatal("empty rules must be nil")
	}
	if _, err := RulesFromLines("a.example", ""); !errors.Is(err, ErrRuleFormat) { //nolint:noinlineerr // Test.
		t.Fatal("a rule without + or - must be refused")
	}
	for name, ok := range map[string]bool{"office": true, "a b": true, "": false, " x": false, "x\n": false, string(make([]byte, 65)): false} {
		if (CheckGroupName(name) == nil) != ok {
			t.Errorf("group name %q", name)
		}
	}
}

func TestMultiUseToken(t *testing.T) {
	t.Parallel()
	s, err := OpenStore(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	now := time.Unix(1_800_000_000, 0)
	if err = s.CreateGroup("a", now); err != nil { //nolint:noinlineerr // Test setup.
		t.Fatal(err)
	}
	for _, uses := range []int{0, -1, MaxTokenUses + 1} {
		if _, err = s.CreateTokenUses("a", time.Hour, uses, now); !errors.Is(err, ErrTokenUses) { //nolint:noinlineerr // Table of checks.
			t.Fatalf("uses %d: %v", uses, err)
		}
	}
	token, err := s.CreateTokenUses("a", time.Hour, 3, now)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(string) (string, error) { return "fp", nil }
	for i := range 3 {
		c := &Computer{Hostname: "pc-" + string(rune('1'+i)), OS: "linux"}
		if err = s.Enroll(token, c, now, issue); err != nil { //nolint:noinlineerr // Table of checks.
			t.Fatalf("use %d: %v", i+1, err)
		}
		tokens, _ := s.Tokens()
		if tokens[0].Enrolled != i+1 || tokens[0].Uses != 3 || tokens[0].Used != (i == 2) {
			t.Fatalf("after use %d: %+v", i+1, tokens[0])
		}
	}
	if err = s.Enroll(token, &Computer{Hostname: "pc-4"}, now, issue); !errors.Is(err, ErrBadToken) { //nolint:noinlineerr // Table of checks.
		t.Fatalf("fourth use: %v", err)
	}
	tokens, _ := s.Tokens()
	if tokens[0].Status(now) != "used" || tokens[0].UseCount() != "3/3" {
		t.Fatalf("token after all uses: %+v %s", tokens[0], tokens[0].Status(now))
	}
	list, _ := s.Computers()
	if len(list) != 3 {
		t.Fatalf("computers: %d", len(list))
	}
	log, _ := s.AuditLog(time.Time{}, 10)
	if len(log) != 3 || log[0].Action != "computer.enroll" || log[0].Actor != "token:"+tokens[0].ID {
		t.Fatalf("audit: %+v", log[0])
	}

	// An expired multi-use token enrolls nobody; a partly used one can be
	// revoked.
	token, _ = s.CreateTokenUses("a", time.Hour, 5, now)
	if err = s.Enroll(token, &Computer{Hostname: "late"}, now.Add(2*time.Hour), issue); !errors.Is(err, ErrBadToken) { //nolint:noinlineerr // Table of checks.
		t.Fatalf("expired: %v", err)
	}
	token, _ = s.CreateTokenUses("a", time.Hour, 5, now.Add(time.Second))
	if err = s.Enroll(token, &Computer{Hostname: "pc-5"}, now, issue); err != nil { //nolint:noinlineerr // Test setup.
		t.Fatal(err)
	}
	tokens, _ = s.Tokens()
	if _, err = s.RevokeToken(tokens[0].ID); err != nil { //nolint:noinlineerr // Table of checks.
		t.Fatalf("revoke a partly used token: %v", err)
	}
	if err = s.Enroll(token, &Computer{Hostname: "pc-6"}, now, issue); !errors.Is(err, ErrBadToken) { //nolint:noinlineerr // Table of checks.
		t.Fatalf("revoked token: %v", err)
	}
}

func TestReplaceAndRemoveComputer(t *testing.T) {
	t.Parallel()
	s, err := OpenStore(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	now := time.Unix(1_800_000_000, 0)
	if err = s.CreateGroup("a", now); err != nil { //nolint:noinlineerr // Test setup.
		t.Fatal(err)
	}
	token, _ := s.CreateTokenUses("a", 2*time.Hour, 3, now)
	issue := func(string) (string, error) { return "fp", nil }
	enroll := func(host string, at time.Time) *Computer {
		t.Helper()
		c := &Computer{Hostname: host, OS: "linux"}
		if err := s.Enroll(token, c, at, issue); err != nil { //nolint:noinlineerr // Test setup.
			t.Fatal(err)
		}
		return c
	}
	old := enroll("pc-1", now)
	other := enroll("pc-2", now.Add(time.Second))
	reinstalled := enroll("pc-1", now.Add(time.Hour))

	same, err := s.SameHostname(reinstalled)
	if err != nil || len(same) != 1 || same[0].ID != old.ID {
		t.Fatalf("same host name: %v %v", same, err)
	}
	if same, _ = s.SameHostname(other); len(same) != 0 { //nolint:noinlineerr // Table of checks.
		t.Fatalf("pc-2 has no twin: %v", same)
	}
	log, _ := s.AuditLog(time.Time{}, 1)
	if !strings.Contains(log[0].Detail, "same host name as "+old.ID) {
		t.Fatalf("enroll audit: %q", log[0].Detail)
	}

	// An open alert of the old entry, to be removed with it.
	if _, err = s.raise(old.ID, AlertSilent, "", LevelWarning, "silent", 1, now); err != nil { //nolint:noinlineerr // Test setup.
		t.Fatal(err)
	}

	// Replace needs two entries with the same host name.
	for _, pair := range [][2]string{{old.ID, other.ID}, {old.ID, old.ID}} {
		if err = s.ReplaceComputer(pair[0], pair[1]); !errors.Is(err, ErrNotSameHost) { //nolint:noinlineerr // Table of checks.
			t.Fatalf("replace %v: %v", pair, err)
		}
	}
	if err = s.ReplaceComputer(reinstalled.ID, old.ID); !errors.Is(err, ErrReplaceOlder) { //nolint:noinlineerr // Table of checks.
		t.Fatalf("replace the newer entry by the older one: %v", err)
	}
	if err = s.ReplaceComputer("nope", reinstalled.ID); !errors.Is(err, ErrNotFound) { //nolint:noinlineerr // Table of checks.
		t.Fatalf("replace unknown: %v", err)
	}
	// Remove needs a revoked computer.
	if _, err = s.RemoveComputer(old.ID); !errors.Is(err, ErrNotRevoked) { //nolint:noinlineerr // Table of checks.
		t.Fatalf("remove active: %v", err)
	}
	if err = s.ReplaceComputer(old.ID, reinstalled.ID); err != nil { //nolint:noinlineerr // Table of checks.
		t.Fatal(err)
	}
	if c, _ := s.Computer(old.ID); !c.Revoked {
		t.Fatal("the replaced computer must be revoked")
	}
	if same, _ = s.SameHostname(reinstalled); len(same) != 0 { //nolint:noinlineerr // Table of checks.
		t.Fatalf("revoked twin still listed: %v", same)
	}
	removed, err := s.RemoveComputer(old.ID)
	if err != nil || removed.Hostname != "pc-1" {
		t.Fatalf("remove: %v %v", removed, err)
	}
	if _, err = s.Computer(old.ID); !errors.Is(err, ErrNotFound) { //nolint:noinlineerr // Table of checks.
		t.Fatalf("removed computer still there: %v", err)
	}
	alerts, _ := s.Alerts(AlertFilter{Computer: old.ID})
	if len(alerts) != 0 {
		t.Fatalf("alerts of the removed computer: %v", alerts)
	}
	if _, err = s.RemoveComputer(old.ID); !errors.Is(err, ErrNotFound) { //nolint:noinlineerr // Table of checks.
		t.Fatalf("remove twice: %v", err)
	}
	list, _ := s.Computers()
	if len(list) != 2 {
		t.Fatalf("computers left: %d", len(list))
	}
}
