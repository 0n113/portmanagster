package managed

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/safing/portmaster/base/log"
	"github.com/safing/portmaster/mgmt/policy"
)

const (
	fileNewClientKey  = fileClientKey + ".new"
	fileNewClientCert = fileClientCert + ".new"
	// renewShare is the share of the validity left at which the client
	// certificate is renewed.
	renewShare = 3
	// maxRequestBody limits the answers of the server except the policy.
	maxRequestBody = 64 << 10
)

var (
	errCertExpired  = errors.New("the client certificate expired")
	errCertNotValid = errors.New("the client certificate is not valid yet")
	errWrongCertKey = errors.New("the certificate is not for the new key")
)

// clientCert returns the parsed client certificate.
func (d stateDir) clientCert() (*x509.Certificate, error) {
	der, err := d.clientCertDER()
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// checkClientCert returns a clear error for a client certificate that is
// expired or not valid yet, before the TLS handshake fails with a vague one.
func (d stateDir) checkClientCert(now time.Time) error {
	cert, err := d.clientCert()
	if err != nil {
		return err
	}
	switch {
	case now.After(cert.NotAfter):
		return fmt.Errorf("%w on %s (local time %s): enroll again, or correct the clock of this computer",
			errCertExpired, cert.NotAfter.UTC().Format(time.DateTime), now.UTC().Format(time.DateTime))
	case now.Before(cert.NotBefore):
		return fmt.Errorf("%w, it is valid from %s (local time %s): correct the clock of this computer",
			errCertNotValid, cert.NotBefore.UTC().Format(time.DateTime), now.UTC().Format(time.DateTime))
	}
	return nil
}

// renewDue tells whether the client certificate should be renewed: when a
// third of its validity is left.
func renewDue(cert *x509.Certificate, now time.Time) bool {
	total := cert.NotAfter.Sub(cert.NotBefore)
	return cert.NotAfter.Sub(now) < total/renewShare
}

// finishRenewal completes a renewal that was interrupted between writing
// the new key and certificate and moving them into place. The server
// accepts the new certificate already.
func (d stateDir) finishRenewal() error {
	_, err := os.Stat(d.path(fileNewClientCert))
	if errors.Is(err, os.ErrNotExist) {
		// Without the certificate, a new key alone is of no use.
		_ = os.Remove(d.path(fileNewClientKey))
		return nil
	}
	if err != nil {
		return err
	}
	_, err = os.Stat(d.path(fileNewClientKey))
	if err == nil {
		err = os.Rename(d.path(fileNewClientKey), d.path(fileClientKey))
		if err != nil {
			return err
		}
	}
	return os.Rename(d.path(fileNewClientCert), d.path(fileClientCert))
}

// renewCert gets a new client certificate for a new key from the server.
func renewCert(ctx context.Context, dir stateDir, s *State) (*x509.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(&policy.RenewRequest{
		CSR: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
	})
	if err != nil {
		return nil, err
	}
	endpoint, err := serverURL(s.Server, "/v1/renew")
	if err != nil {
		return nil, err
	}
	client, err := mtlsClient(dir, s)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, explainTLS(err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxRequestBody))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: %s: %s", errServerRefused, resp.Status, strings.TrimSpace(string(data)))
	}
	var rr policy.RenewResponse
	err = json.Unmarshal(data, &rr)
	if err != nil {
		return nil, fmt.Errorf("parse renewal: %w", err)
	}
	block, _ := pem.Decode([]byte(rr.Certificate))
	if block == nil || block.Type != pemTypeCert {
		return nil, fmt.Errorf("renewal: %w", errNoPEM)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, fmt.Errorf("renewal: %w", errWrongCertKey)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	// Both files first, then into place; finishRenewal completes an
	// interrupted move.
	err = dir.writeFile(fileNewClientKey, pem.EncodeToMemory(&pem.Block{Type: pemTypeKey, Bytes: keyDER}))
	if err != nil {
		return nil, err
	}
	err = dir.writeFile(fileNewClientCert, []byte(rr.Certificate))
	if err != nil {
		return nil, err
	}
	return cert, dir.finishRenewal()
}

// renewIfDue renews the client certificate when a third of its validity is
// left. Errors are logged: the certificate is still valid for a while.
func (m *Managed) renewIfDue(ctx context.Context) {
	st, err := m.dir.loadState()
	if err != nil {
		return
	}
	cert, err := m.dir.clientCert()
	if err != nil || !renewDue(cert, time.Now()) {
		return
	}
	newCert, err := renewCert(ctx, m.dir, st)
	if err != nil {
		log.Warningf("managed: renew the client certificate (valid until %s): %s", cert.NotAfter.UTC().Format(time.DateTime), err)
		return
	}
	log.Infof("managed: renewed the client certificate, valid until %s", newCert.NotAfter.UTC().Format(time.DateTime))
}

// explainTLS adds the local time to certificate time errors of the TLS
// handshake: they mostly come from a clock that is far off.
func explainTLS(err error) error {
	certErr, ok := errors.AsType[x509.CertificateInvalidError](err)
	if ok && certErr.Reason == x509.Expired {
		return fmt.Errorf("%w (local time %s: check the clock of this computer)", err, time.Now().UTC().Format(time.DateTime))
	}
	return err
}
