package managed

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/safing/jess"

	"github.com/safing/portmaster/mgmt/policy"
	"github.com/safing/portmaster/mgmt/server"
)

// keyStatement signs a key statement with the offline key and applies it on
// the test server.
func keyStatement(t *testing.T, e *testEnv, key *jess.Signet, action, next string) {
	t.Helper()
	data, err := policy.SignKeyStatement(&policy.KeyStatement{Action: action, Key: next}, key, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = server.ApplyKeyStatement(e.srv.Dir, data)
	if err != nil {
		t.Fatal(err)
	}
}

func TestOfflineKeyRotationClient(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	ctx := context.Background()
	oldKey, oldFP := offlineSetup(t, e)
	now := time.Now()
	publish(t, e, oldKey, now)
	r := e.enrollReq()
	r.OfflineKeyFP = oldFP
	_, err := e.m.Enroll(ctx, r)
	if err != nil {
		t.Fatal(err)
	}

	// Rotation: the policy signed with the old key is no longer sent; the
	// computer keeps it until the group is signed with the new key.
	newKey, err := policy.GenerateKey("offline 2")
	if err != nil {
		t.Fatal(err)
	}
	newPub, _ := newKey.Export(false)
	keyStatement(t, e, oldKey, policy.KeyRotate, newPub)
	err = e.m.pull(ctx)
	if !errors.Is(err, errNoPolicyYet) || e.m.Status().OfflineKeyFP != oldFP {
		t.Fatalf("pull before re-signing: %v, pin %s", err, e.m.Status().OfflineKeyFP)
	}
	err = e.srv.Store.SetGroupPolicy("office", map[string]any{keyAskTimeout: 55}, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	publish(t, e, newKey, now.Add(time.Second))
	err = e.m.pull(ctx)
	if err != nil {
		t.Fatal(err)
	}
	newFP := keyFP(newPub)
	if e.m.Status().OfflineKeyFP != newFP || !sameValue(e.a.effectiveValue(keyAskTimeout), 55) {
		t.Fatalf("after rotation: pin %s, value %v", e.m.Status().OfflineKeyFP, e.a.effectiveValue(keyAskTimeout))
	}
	// The old key cannot sign for this computer any more.
	g, _ := e.srv.Store.Group("office")
	stale, _ := policy.SignGroup(server.ExportGroup(g), oldKey, now.Add(2*time.Second))
	if _, err := e.srv.Publish("office", stale); err == nil { //nolint:noinlineerr // Table of checks.
		t.Fatal("server published a policy signed with the old key")
	}

	// Off, signed with the current key: the plain policies apply again.
	keyStatement(t, e, newKey, policy.KeyOff, "")
	err = e.srv.Store.SetGroupPolicy("office", map[string]any{keyAskTimeout: 66}, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	err = e.m.pull(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if e.m.Status().OfflineKeyFP != "" || !sameValue(e.a.effectiveValue(keyAskTimeout), 66) {
		t.Fatalf("after off: pin %s, value %v", e.m.Status().OfflineKeyFP, e.a.effectiveValue(keyAskTimeout))
	}
	// The old key cannot be set again: its statements could be replayed.
	oldPub, _ := oldKey.Export(false)
	if _, err := server.SetOfflineKey(e.srv.Dir, oldPub); !errors.Is(err, server.ErrKeyUsed) { //nolint:noinlineerr // Table of checks.
		t.Fatalf("old key set again: %v", err)
	}
}

func TestPolicyKeyRotationClient(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	ctx := context.Background()
	_, err := e.m.Enroll(ctx, e.enrollReq())
	if err != nil {
		t.Fatal(err)
	}

	nextFP, err := server.RotatePolicyKey(e.srv.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.RotatePolicyKey(e.srv.Dir); !errors.Is(err, server.ErrRotationRunning) { //nolint:noinlineerr // Table of checks.
		t.Fatalf("second rotation: %v", err)
	}
	_, rows, err := server.RotationStatus(e.srv.Store, e.srv.Dir)
	if err != nil || len(rows) != 1 || rows[0].Ready {
		t.Fatalf("status before pull: %+v %v", rows, err)
	}
	err = e.m.pull(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if e.m.Status().NextPolicyKeyFP != nextFP {
		t.Fatalf("next key not learned: %+v", e.m.Status())
	}
	_, rows, _ = server.RotationStatus(e.srv.Store, e.srv.Dir)
	if !rows[0].Ready {
		t.Fatal("computer not ready after its report")
	}

	err = server.CommitPolicyKey(e.srv.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if fp := e.srv.PolicyKeyFP(); fp != nextFP {
		t.Fatalf("server key after commit: %s", fp)
	}
	err = e.m.pull(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s := e.m.Status(); s.PolicyKeyFP != nextFP || s.NextPolicyKeyFP != "" {
		t.Fatalf("after commit: %+v", s)
	}
	err = e.m.applyStored(true)
	if err != nil {
		t.Fatalf("stored policy after rotation: %v", err)
	}

	// A computer that missed the next key refuses the policies.
	_, err = server.RotatePolicyKey(e.srv.Dir)
	if err != nil {
		t.Fatal(err)
	}
	err = server.CommitPolicyKey(e.srv.Dir)
	if err != nil {
		t.Fatal(err)
	}
	err = e.m.pull(ctx)
	if err == nil {
		t.Fatal("policy signed with an unknown key accepted")
	}
}
