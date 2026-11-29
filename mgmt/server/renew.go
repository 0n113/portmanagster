package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/safing/portmaster/mgmt/policy"
)

// errCertChanged is returned when a renewal is made with a certificate that
// is no longer one of the computer.
var errCertChanged = errors.New("the client certificate changed meanwhile")

// RenewCert stores the renewed certificate of a computer. usedFP is the
// certificate of the renewal request: if it is the current one, it becomes
// the previous one, which the server accepts until the computer uses the
// new one; if it is the previous one (the answer of an earlier renewal did
// not arrive), only the current one is replaced.
func (s *Store) RenewCert(id, usedFP, newFP string, expires time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.computer(id)
	if err != nil {
		return err
	}
	prev := c.PrevCertFP
	switch usedFP {
	case c.CertFP:
		prev = c.CertFP
	case c.PrevCertFP:
	default:
		return errCertChanged
	}
	return s.exec(`UPDATE computers SET cert_fp = ?, prev_cert_fp = ?, cert_expires = ? WHERE id = ?`,
		newFP, prev, expires.Unix(), id)
}

// DropPrevCert forgets the previous certificate of a computer once it uses
// the current one.
func (s *Store) DropPrevCert(id, currentFP string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.exec(`UPDATE computers SET prev_cert_fp = '' WHERE id = ? AND cert_fp = ?`, id, currentFP)
}

// handleRenew issues a new client certificate for a CSR, authenticated with
// the current (or, after a lost answer, the previous) certificate.
func (s *Server) handleRenew(w http.ResponseWriter, r *http.Request) {
	c, err := s.authenticate(r)
	if err != nil {
		s.Log.Warn("renewal denied", "remote", r.RemoteAddr, "err", err)
		writeError(w, http.StatusForbidden, "access denied")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestSize))
	if err != nil {
		writeError(w, http.StatusBadRequest, "cannot read request")
		return
	}
	var req policy.RenewRequest
	err = json.Unmarshal(body, &req)
	if err != nil || req.CSR == "" {
		writeError(w, http.StatusBadRequest, "invalid renewal request")
		return
	}
	now := s.Now()
	certDER, err := s.CA.IssueClient(req.CSR, c.ID, now, s.clientValidity())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	expires := now.Add(s.clientValidity()).UTC().Truncate(time.Second)
	err = s.Store.RenewCert(c.ID, c.UsedCertFP, policy.Fingerprint(certDER), expires)
	if err != nil {
		s.Log.Error("store renewed certificate", "id", c.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "renewal failed")
		return
	}
	s.Log.Info("client certificate renewed", "id", c.ID, "hostname", c.Hostname, "expires", expires)
	writeJSON(w, http.StatusOK, &policy.RenewResponse{Certificate: string(certPEM(certDER))})
}
