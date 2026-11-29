package managed

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/safing/portmaster/mgmt/policy"
	"github.com/safing/portmaster/mgmt/server"
)

// certFP returns the fingerprint of the client certificate.
func (e *testEnv) certFP(t *testing.T) string {
	t.Helper()
	der, err := e.m.dir.clientCertDER()
	if err != nil {
		t.Fatal(err)
	}
	return policy.Fingerprint(der)
}

func (e *testEnv) serverFPs(t *testing.T) (current, prev string) {
	t.Helper()
	list, err := e.srv.Store.Computers()
	if err != nil || len(list) != 1 {
		t.Fatalf("computers: %d %v", len(list), err)
	}
	return list[0].CertFP, list[0].PrevCertFP
}

func TestCertRenewal(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	ctx := context.Background()

	_, err := e.m.Enroll(ctx, e.enrollReq())
	if err != nil {
		t.Fatal(err)
	}
	enrolled := e.certFP(t)
	err = e.m.pull(ctx)
	if err != nil || e.certFP(t) != enrolled {
		t.Fatalf("renewed although not due: %v", err)
	}

	// A renewal keeps the previous certificate valid on the server.
	e.srv.ClientValidity = time.Minute
	st, _ := e.m.dir.loadState()
	_, err = renewCert(ctx, e.m.dir, st)
	if err != nil {
		t.Fatal(err)
	}
	short := e.certFP(t)
	if cur, prev := e.serverFPs(t); cur != short || prev != enrolled {
		t.Fatalf("after renewal: server %s prev %s, client %s", cur, prev, short)
	}

	// The short certificate is due: the pull renews it; the previous one
	// is dropped once the new one is used.
	e.srv.ClientValidity = time.Hour
	err = e.m.pull(ctx)
	if err != nil {
		t.Fatal(err)
	}
	long := e.certFP(t)
	if long == short {
		t.Fatal("due certificate not renewed")
	}
	err = e.m.pull(ctx)
	if err != nil || e.certFP(t) != long {
		t.Fatalf("renewed although not due: %v", err)
	}
	if cur, prev := e.serverFPs(t); cur != long || prev != "" {
		t.Fatalf("previous certificate not dropped: %s %s", cur, prev)
	}
	if exp := e.m.Status().CertExpires; time.Until(exp) < 50*time.Minute {
		t.Fatalf("status expiry %s", exp)
	}

	// A renewal whose answer is lost: the computer keeps using the old
	// certificate, which the server still accepts, and renews from it.
	key, _ := os.ReadFile(e.m.dir.path(fileClientKey))
	crt, _ := os.ReadFile(e.m.dir.path(fileClientCert))
	_, err = renewCert(ctx, e.m.dir, st)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.m.dir.writeFile(fileClientKey, key); err != nil { //nolint:noinlineerr // Test setup.
		t.Fatal(err)
	}
	if err := e.m.dir.writeFile(fileClientCert, crt); err != nil { //nolint:noinlineerr // Test setup.
		t.Fatal(err)
	}
	if _, err := fetchPolicy(ctx, e.m.dir, st); err != nil { //nolint:noinlineerr // Table of checks.
		t.Fatalf("old certificate after a lost renewal: %v", err)
	}
	_, err = renewCert(ctx, e.m.dir, st)
	if err != nil {
		t.Fatalf("renewal from the old certificate: %v", err)
	}
	err = e.m.pull(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// An interrupted move is completed before the next request.
	err = os.Rename(e.m.dir.path(fileClientCert), e.m.dir.path(fileNewClientCert))
	if err != nil {
		t.Fatal(err)
	}
	err = e.m.pull(ctx)
	if err != nil {
		t.Fatalf("pull after an interrupted renewal: %v", err)
	}
}

func TestCertTimeErrors(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	_, err := e.m.Enroll(context.Background(), e.enrollReq())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := e.m.dir.clientCert()
	if err != nil {
		t.Fatal(err)
	}
	if err := e.m.dir.checkClientCert(cert.NotAfter.Add(time.Hour)); !errors.Is(err, errCertExpired) { //nolint:noinlineerr // Table of checks.
		t.Errorf("expired: %v", err)
	}
	if err := e.m.dir.checkClientCert(cert.NotBefore.Add(-time.Hour)); !errors.Is(err, errCertNotValid) { //nolint:noinlineerr // Table of checks.
		t.Errorf("not yet valid: %v", err)
	}
	if renewDue(cert, time.Now()) {
		t.Error("a new certificate is due")
	}
	if !renewDue(cert, cert.NotAfter.Add(-time.Hour)) {
		t.Error("a certificate an hour before expiry is not due")
	}
}

func TestServerCertRenewal(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)
	ctx := context.Background()
	_, err := e.m.Enroll(ctx, e.enrollReq())
	if err != nil {
		t.Fatal(err)
	}
	oldFP := e.srv.ServerFP()

	// Enrolled computers check the server against the CA and the host
	// name: a renewed certificate works without anything else.
	cert, err := server.RenewServerCert(e.srv.Dir, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if hosts := server.CertHosts(cert); len(hosts) != 1 || hosts[0] != "127.0.0.1" {
		t.Fatalf("hosts of the renewed certificate: %v", hosts)
	}
	newFP := e.srv.ServerFP()
	if newFP == oldFP {
		t.Fatal("the server still uses the old certificate")
	}
	err = e.m.pull(ctx)
	if err != nil {
		t.Fatalf("pull after the server certificate renewal: %v", err)
	}
	// Enroll commands with the old fingerprint no longer work.
	if err := e.m.Leave(); err != nil { //nolint:noinlineerr // Test setup.
		t.Fatal(err)
	}
	e.token, _ = e.srv.Store.CreateToken("office", time.Hour, time.Now())
	if _, err := e.m.Enroll(ctx, e.enrollReq()); !errors.Is(err, errServerPin) { //nolint:noinlineerr // Table of checks.
		t.Fatalf("enroll with the old server fingerprint: %v", err)
	}
	r := e.enrollReq()
	r.ServerFP = newFP
	if _, err := e.m.Enroll(ctx, r); err != nil { //nolint:noinlineerr // Table of checks.
		t.Fatalf("enroll with the new fingerprint: %v", err)
	}

	// A certificate without the address the computers use breaks them.
	_, err = server.RenewServerCert(e.srv.Dir, []string{"pm.example.lan"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := e.m.pull(ctx); err == nil { //nolint:noinlineerr // Table of checks.
		t.Fatal("pull with a certificate for another host name")
	}
}
