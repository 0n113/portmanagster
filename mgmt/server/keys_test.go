package server

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/safing/jess"

	"github.com/safing/portmaster/mgmt/policy"
)

func signStatement(t *testing.T, key *jess.Signet, action, next string) []byte {
	t.Helper()
	data, err := policy.SignKeyStatement(&policy.KeyStatement{Action: action, Key: next}, key, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestApplyKeyStatement(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	a, aPub := offlineKeys(t)
	b, bPub := offlineKeys(t)
	_, cPub := offlineKeys(t)

	if _, _, err := ApplyKeyStatement(dir, signStatement(t, a, policy.KeyRotate, bPub)); !errors.Is(err, ErrNoOfflineKeySet) { //nolint:noinlineerr // Table of checks.
		t.Fatalf("without key: %v", err)
	}
	_, err := SetOfflineKey(dir, aPub)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ApplyKeyStatement(dir, signStatement(t, b, policy.KeyRotate, cPub)); err == nil { //nolint:noinlineerr // Table of checks.
		t.Fatal("statement of another key applied")
	}
	if _, _, err := ApplyKeyStatement(dir, signStatement(t, a, policy.KeyRotate, aPub)); !errors.Is(err, ErrKeyUsed) { //nolint:noinlineerr // Table of checks.
		t.Fatalf("rotation to the same key: %v", err)
	}
	_, fp, err := ApplyKeyStatement(dir, signStatement(t, a, policy.KeyRotate, bPub))
	if err != nil {
		t.Fatal(err)
	}
	if text, _ := ReadOfflineKey(dir); text != bPub || fp == "" {
		t.Fatalf("key after rotation: %.40q %s", text, fp)
	}
	// Back to the old key would let old statements apply again.
	if _, _, err := ApplyKeyStatement(dir, signStatement(t, b, policy.KeyRotate, aPub)); !errors.Is(err, ErrKeyUsed) { //nolint:noinlineerr // Table of checks.
		t.Fatalf("rotation back: %v", err)
	}
	_, _, err = ApplyKeyStatement(dir, signStatement(t, b, policy.KeyOff, ""))
	if err != nil {
		t.Fatal(err)
	}
	if text, _ := ReadOfflineKey(dir); text != "" {
		t.Fatal("offline key still set after off")
	}
	chain, err := ReadOfflineChain(dir)
	if err != nil || len(chain) != 2 {
		t.Fatalf("chain: %d %v", len(chain), err)
	}
	for _, used := range []string{aPub, bPub} {
		if _, err := SetOfflineKey(dir, used); !errors.Is(err, ErrKeyUsed) { //nolint:noinlineerr // Table of checks.
			t.Errorf("used key set again: %v", err)
		}
	}
	if _, err := SetOfflineKey(dir, cPub); err != nil { //nolint:noinlineerr // Table of checks.
		t.Errorf("new key after off: %v", err)
	}
}

func TestRotatedPolicies(t *testing.T) {
	t.Parallel()
	s, ts := newTestServer(t)
	now := time.Now()
	if err := s.Store.CreateGroup(groupOffice, now); err != nil { //nolint:noinlineerr // Test setup.
		t.Fatal(err)
	}
	a, aPub := offlineKeys(t)
	_, bPub := offlineKeys(t)
	if _, err := SetOfflineKey(s.Dir, aPub); err != nil { //nolint:noinlineerr // Test setup.
		t.Fatal(err)
	}
	g, _ := s.Store.Group(groupOffice)
	signed, _ := policy.SignGroup(ExportGroup(g), a, now)
	if _, err := s.Publish(groupOffice, signed); err != nil { //nolint:noinlineerr // Test setup.
		t.Fatal(err)
	}
	token, _ := s.Store.CreateToken(groupOffice, time.Hour, now)
	client, er, _ := enroll(t, s, ts.URL, token)
	if er.NextPolicyKey != "" {
		t.Fatal("next policy key without rotation")
	}

	// After a rotation the policy signed with the old key is not sent.
	_, _, err := ApplyKeyStatement(s.Dir, signStatement(t, a, policy.KeyRotate, bPub))
	if err != nil {
		t.Fatal(err)
	}
	if _, code := getPolicy(t, s, ts.URL, client.cert); code != http.StatusServiceUnavailable {
		t.Fatalf("policy signed with the old key: %d", code)
	}

	// Off: plain policies with the chain and, during a policy key
	// rotation, the next key.
	_, _, err = ApplyKeyStatement(s.Dir, signStatement(t, a, policy.KeyOff, ""))
	if err == nil {
		t.Fatal("off statement of the replaced key applied")
	}
	if err := os.Remove(filepath.Join(s.Dir, FileOfflinePub)); err != nil { //nolint:noinlineerr // Test setup.
		t.Fatal(err)
	}
	next, err := RotatePolicyKey(s.Dir)
	if err != nil {
		t.Fatal(err)
	}
	serverKey, _ := jess.RecipientFromTextFormat(s.PolicyPub)
	data, code := getPolicy(t, s, ts.URL, client.cert)
	if code != http.StatusOK {
		t.Fatalf("policy: %d", code)
	}
	p, err := policy.Verify(data, serverKey, er.ComputerID)
	if err != nil {
		t.Fatal(err)
	}
	nextKey, _ := jess.RecipientFromTextFormat(p.NextPolicyKey)
	if fp, _ := policy.KeyFingerprint(nextKey); fp != next || len(p.OfflineChain) != 1 {
		t.Fatalf("policy: next %s, chain %d", fp, len(p.OfflineChain))
	}
	if err := AbortPolicyKeyRotation(s.Dir); err != nil { //nolint:noinlineerr // Table of checks.
		t.Fatal(err)
	}
	if err := AbortPolicyKeyRotation(s.Dir); !errors.Is(err, ErrNoRotation) { //nolint:noinlineerr // Table of checks.
		t.Fatalf("second abort: %v", err)
	}
	if err := CommitPolicyKey(s.Dir); !errors.Is(err, ErrNoRotation) { //nolint:noinlineerr // Table of checks.
		t.Fatalf("commit without rotation: %v", err)
	}
	data, _ = getPolicy(t, s, ts.URL, client.cert)
	p, _ = policy.Verify(data, serverKey, er.ComputerID)
	if p == nil || p.NextPolicyKey != "" {
		t.Fatalf("next key after abort: %+v", p)
	}
}
