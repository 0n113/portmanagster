package policy

import (
	"errors"
	"testing"
	"time"

	"github.com/safing/jess"
)

type testKey struct {
	key *jess.Signet
	pub string
}

func newTestKey(t *testing.T, name string) testKey {
	t.Helper()
	key, err := GenerateKey(name)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := key.Export(false)
	if err != nil {
		t.Fatal(err)
	}
	return testKey{key, pub}
}

func statement(t *testing.T, signer testKey, action, next string) []byte {
	t.Helper()
	data, err := SignKeyStatement(&KeyStatement{Action: action, Key: next}, signer.key, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestKeyStatements(t *testing.T) {
	t.Parallel()
	a, b, c := newTestKey(t, "a"), newTestKey(t, "b"), newTestKey(t, "c")

	if _, err := SignKeyStatement(&KeyStatement{Action: KeyRotate, Key: "garbage"}, a.key, time.Now()); !errors.Is(err, ErrBadStatement) { //nolint:noinlineerr // Table of checks.
		t.Errorf("bad new key: %v", err)
	}
	if _, err := SignKeyStatement(&KeyStatement{Action: "explode"}, a.key, time.Now()); !errors.Is(err, ErrBadStatement) { //nolint:noinlineerr // Table of checks.
		t.Errorf("bad action: %v", err)
	}
	ab := statement(t, a, KeyRotate, b.pub)
	if _, err := VerifyKeyStatement(ab, publicKey(t, b.key)); err == nil { //nolint:noinlineerr // Table of checks.
		t.Error("statement verified with the wrong key")
	}
	st, err := VerifyKeyStatement(ab, publicKey(t, a.key))
	if err != nil || st.Key != b.pub {
		t.Fatalf("verify: %+v %v", st, err)
	}
	// A group policy is no key statement.
	gp, _ := SignGroup(&GroupPolicy{Group: groupOffice}, a.key, time.Now())
	if _, err := VerifyKeyStatement(gp, publicKey(t, a.key)); !errors.Is(err, ErrBadStatement) { //nolint:noinlineerr // Table of checks.
		t.Errorf("group policy as statement: %v", err)
	}

	bOff := statement(t, b, KeyOff, "")
	cOff := statement(t, c, KeyOff, "")
	for _, tc := range []struct {
		name   string
		pinned string
		chain  [][]byte
		want   string
	}{
		{"no chain", a.pub, nil, a.pub},
		{"rotated", a.pub, [][]byte{ab}, b.pub},
		{"pinned after the rotation", b.pub, [][]byte{ab}, b.pub},
		{"rotated then off", a.pub, [][]byte{ab, bOff}, ""},
		{"off by another key", a.pub, [][]byte{cOff}, a.pub},
		{"two rotations", a.pub, [][]byte{ab, statement(t, b, KeyRotate, c.pub)}, c.pub},
	} {
		got, err := FollowChain(tc.pinned, tc.chain)
		if err != nil || got != tc.want {
			t.Errorf("%s: got %.30q %v", tc.name, got, err)
		}
	}
}

func TestOpenRotation(t *testing.T) {
	t.Parallel()
	a, b, c := newTestKey(t, "a"), newTestKey(t, "b"), newTestKey(t, "c")
	now := time.Unix(1_800_000_000, 0)
	signed := func(k testKey, at time.Time) []byte {
		t.Helper()
		data, err := SignGroup(&GroupPolicy{Group: groupOffice, Settings: map[string]any{keyAsk: 33}}, k.key, at)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	pins := Pins{OfflineKey: a.pub, GroupVersions: map[string]uint64{groupOffice: 1_800_000_000}}
	ab := statement(t, a, KeyRotate, b.pub)

	// Rotated: the policy signed with the new key passes, the pin moves.
	p := &Policy{Group: groupOffice, Signed: signed(b, now.Add(time.Hour)), OfflineKey: b.pub, OfflineChain: [][]byte{ab}}
	_, after, err := Open(p, pins)
	if err != nil || after.OfflineKey != b.pub {
		t.Fatalf("rotated: %v %.30q", err, after.OfflineKey)
	}
	// Without the statement, the new key is refused; the old key's
	// signature no longer counts after the rotation.
	p.OfflineChain = nil
	if _, _, err := Open(p, pins); !errors.Is(err, ErrOfflineKeyChanged) { //nolint:noinlineerr // Table of checks.
		t.Errorf("without statement: %v", err)
	}
	old := &Policy{Group: groupOffice, Signed: signed(a, now.Add(time.Hour)), OfflineKey: b.pub, OfflineChain: [][]byte{ab}}
	if _, _, err := Open(old, pins); err == nil { //nolint:noinlineerr // Table of checks.
		t.Error("policy signed with the replaced key accepted")
	}
	// Versions stay protected across the rotation.
	p = &Policy{Group: groupOffice, Signed: signed(b, now.Add(-time.Hour)), OfflineKey: b.pub, OfflineChain: [][]byte{ab}}
	if _, _, err := Open(p, pins); !errors.Is(err, ErrGroupRollback) { //nolint:noinlineerr // Table of checks.
		t.Errorf("older version after rotation: %v", err)
	}

	// Off: a plain policy passes once the pinned key said so, and the pin
	// is gone; a statement of another key does not count.
	plain := &Policy{Group: groupOffice, Settings: map[string]any{keyAsk: 1}, OfflineChain: [][]byte{statement(t, c, KeyOff, "")}}
	if _, _, err := Open(plain, pins); !errors.Is(err, ErrNotOfflineSigned) { //nolint:noinlineerr // Table of checks.
		t.Errorf("off by another key: %v", err)
	}
	plain.OfflineChain = [][]byte{ab, statement(t, b, KeyOff, "")}
	got, after, err := Open(plain, pins)
	if err != nil || got != plain || after.OfflineKey != "" || after.GroupVersions[groupOffice] != 1_800_000_000 {
		t.Fatalf("off: %v %+v", err, after)
	}
	if pins.OfflineKey != a.pub {
		t.Fatal("input pins changed")
	}
}
