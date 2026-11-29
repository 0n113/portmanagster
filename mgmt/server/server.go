// Package server implements the portmanagster management server: the
// internal CA, enrollment of computers with one-time tokens, and signed
// policies per computer.
package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/safing/jess"

	"github.com/safing/portmaster/mgmt/policy"
)

// Files in the data directory.
const (
	FileCACert     = "ca.crt"
	FileCAKey      = "ca.key"
	FileServerCert = "server.crt"
	FileServerKey  = "server.key"
	FilePolicyKey  = "policy.key"
	FilePolicyPub  = "policy.pub"
	FileDB         = "portmanagster.db"

	maxRequestSize = 64 << 10
	// maxReportSize leaves room for a block summary with policy.MaxBlocks
	// entries of 255-byte fields.
	maxReportSize = 512 << 10
)

var (
	errInitialized = errors.New("data directory is already initialized")
	errNoClientCrt = errors.New("no client certificate")
	errRevoked     = errors.New("computer is revoked")
	errCertUnknown = errors.New("client certificate does not match the computer")
)

// Server is a loaded management server.
type Server struct {
	Dir        string
	Store      *Store
	CA         *CA
	ServerCert tls.Certificate
	PolicyKey  *jess.Signet
	// PolicyPub is the public policy key in jess text format.
	PolicyPub string
	Log       *slog.Logger
	Now       func() time.Time
	// ClientValidity is the validity of new client certificates; 0 is
	// DefaultClientValidity.
	ClientValidity time.Duration

	keyMu  sync.Mutex
	cached *policyKeys
	// certState is the server certificate read from the data directory.
	certState *serverCertState

	// Notify gets the raised and resolved alerts, e.g. Webhook.Notify; nil
	// if there are no notifications.
	Notify func([]AlertEvent)

	// counters of the client API since the start, for the metrics.
	counters apiCounters

	// Started is the start of the server; the silent and backup alerts
	// wait StartGrace after it.
	Started time.Time
}

// StartGrace is the time after the start of the server in which no silent
// or backup alerts are raised or resolved: after an outage, or on a standby
// server restored from a backup, every computer looks silent until its next
// pull (every 5 minutes) and report.
const StartGrace = 15 * time.Minute

// CheckSilent raises and resolves the silent alerts and notifies them; not
// in the StartGrace after the start.
func (s *Server) CheckSilent() error {
	now := s.Now()
	if now.Sub(s.Started) < StartGrace {
		return nil
	}
	events, err := s.Store.CheckSilent(now)
	s.notify(events)
	return err
}

// Init creates the CA, the server certificate for hosts, the policy signing
// key and the database in dir.
func Init(dir, name string, hosts []string, now time.Time) error {
	_, err := os.Stat(filepath.Join(dir, FileCAKey))
	if err == nil {
		return fmt.Errorf("%s: %w", dir, errInitialized)
	}
	err = os.MkdirAll(dir, 0o700)
	if err != nil {
		return err
	}

	ca, err := NewCA(name, now)
	if err != nil {
		return err
	}
	srvDER, srvKey, err := ca.IssueServer(hosts, now)
	if err != nil {
		return err
	}
	caKeyPEM, err := keyPEM(ca.Key)
	if err != nil {
		return err
	}
	srvKeyPEM, err := keyPEM(srvKey)
	if err != nil {
		return err
	}

	pk, err := policy.GenerateKey(name + " policy")
	if err != nil {
		return err
	}
	pkBackup, err := pk.Backup(false)
	if err != nil {
		return err
	}
	pkPub, err := pk.Export(false)
	if err != nil {
		return err
	}

	files := []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{FileCACert, certPEM(ca.Cert.Raw), 0o644},
		{FileCAKey, caKeyPEM, 0o600},
		{FileServerCert, certPEM(srvDER), 0o644},
		{FileServerKey, srvKeyPEM, 0o600},
		{FilePolicyKey, []byte(pkBackup + "\n"), 0o600},
		{FilePolicyPub, []byte(pkPub + "\n"), 0o644},
	}
	for _, f := range files {
		err = os.WriteFile(filepath.Join(dir, f.name), f.data, f.mode)
		if err != nil {
			return err
		}
	}

	store, err := OpenStore(filepath.Join(dir, FileDB))
	if err != nil {
		return err
	}
	err = store.Close()
	if err != nil {
		return err
	}
	return os.Chmod(filepath.Join(dir, FileDB), 0o600)
}

// Load opens an initialized data directory.
func Load(dir string, logger *slog.Logger) (*Server, error) {
	caCert, err := readCert(filepath.Join(dir, FileCACert))
	if err != nil {
		return nil, err
	}
	caKey, err := readKey(filepath.Join(dir, FileCAKey))
	if err != nil {
		return nil, err
	}
	srvCert, err := tls.LoadX509KeyPair(filepath.Join(dir, FileServerCert), filepath.Join(dir, FileServerKey))
	if err != nil {
		return nil, err
	}
	pkText, err := os.ReadFile(filepath.Join(dir, FilePolicyKey))
	if err != nil {
		return nil, err
	}
	pk, err := jess.SenderFromTextFormat(string(trimNL(pkText)))
	if err != nil {
		return nil, fmt.Errorf("policy key: %w", err)
	}
	pubText, err := os.ReadFile(filepath.Join(dir, FilePolicyPub))
	if err != nil {
		return nil, err
	}
	store, err := OpenStore(filepath.Join(dir, FileDB))
	if err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &Server{
		Dir:        dir,
		Store:      store,
		CA:         &CA{Cert: caCert, Key: caKey},
		ServerCert: srvCert,
		PolicyKey:  pk,
		PolicyPub:  string(trimNL(pubText)),
		Log:        logger,
		Now:        time.Now,
		Started:    time.Now(),
	}, nil
}

func trimNL(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return b
}

// Fingerprints returns the fingerprints clients pin at enrollment.
func (s *Server) Fingerprints() (serverCert, policyKey string, err error) {
	serverCert = s.ServerFP()
	key, _, _ := s.keys()
	policyKey, err = policy.KeyFingerprint(key)
	return serverCert, policyKey, err
}

// TLSConfig returns the TLS configuration of the API: client certificates
// of the internal CA are verified if given (enrollment has none yet).
func (s *Server) TLSConfig() *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(s.CA.Cert)
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientCAs:  pool,
		ClientAuth: tls.VerifyClientCertIfGiven,
	}
	// The certificate is chosen per connection, so that a renewed one is
	// used without a restart; clients connecting by IP send no server name,
	// so GetCertificate would not be asked.
	cfg.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		c := cfg.Clone()
		c.GetConfigForClient = nil
		c.Certificates = []tls.Certificate{s.currentCert()}
		return c, nil
	}
	return cfg
}

// Handler returns the HTTP handler of the client API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/policy-key", s.handlePolicyKey)
	mux.HandleFunc("POST /v1/enroll", s.handleEnroll)
	mux.HandleFunc("GET /v1/policy", s.handlePolicy)
	mux.HandleFunc("POST /v1/report", s.handleReport)
	mux.HandleFunc("POST /v1/renew", s.handleRenew)
	return mux
}

// Serve runs the client API on addr until ctx is done.
func (s *Server) Serve(ctx context.Context, addr string) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		TLSConfig:         s.TLSConfig(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServeTLS("", "") }()
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx) //nolint:contextcheck // The parent context is done.
	}
}

// PolicyFor builds and signs the policy of a computer.
func (s *Server) PolicyFor(c *Computer, now time.Time) ([]byte, error) {
	g, err := s.Store.Group(c.Group)
	if err != nil {
		return nil, err
	}
	seq, err := s.Store.PolicySeq()
	if err != nil {
		return nil, err
	}
	offlineKey, err := s.OfflineKey()
	if err != nil {
		return nil, err
	}
	chain, err := ReadOfflineChain(s.Dir)
	if err != nil {
		return nil, err
	}
	key, _, nextPub := s.keys()
	if offlineKey != "" {
		// Offline signing: only the signed group policy, whose content the
		// server cannot change, wrapped for the computer.
		if len(g.Signed) == 0 {
			return nil, fmt.Errorf("group %s: %w", g.Name, ErrNoSignedPolicy)
		}
		if !SignedWith(g, offlineKey) {
			return nil, fmt.Errorf("group %s: %w", g.Name, ErrSignedOldKey)
		}
		return policy.Sign(&policy.Policy{
			Version:       seq,
			Issued:        now.UTC().Truncate(time.Second),
			Computer:      c.ID,
			Group:         g.Name,
			Signed:        g.Signed,
			OfflineKey:    offlineKey,
			OfflineChain:  chain,
			NextPolicyKey: nextPub,
		}, key)
	}
	return policy.Sign(&policy.Policy{
		Version:  seq,
		Issued:   now.UTC().Truncate(time.Second),
		Computer: c.ID,
		Group:    g.Name,
		Settings: g.Settings,
		Locked:   g.Locked,
		Rules:    g.Rules,
		Profiles: g.Profiles,

		BlockSummary:  g.BlockSummary,
		BackupApps:    g.BackupApps,
		OfflineChain:  chain,
		NextPolicyKey: nextPub,
	}, key)
}

// ExportPolicy returns the signed policy of a computer for a file, for
// computers without a connection to the server; the client applies it with
// "portmaster-core manage import". It is the same policy a pull returns.
func (s *Server) ExportPolicy(id string, now time.Time) (*Computer, []byte, error) {
	c, err := s.Store.Computer(id)
	if err != nil {
		return nil, nil, err
	}
	if c.Revoked {
		return nil, nil, fmt.Errorf("%s: %w", id, errRevoked)
	}
	signed, err := s.PolicyFor(c, now)
	if err != nil {
		return nil, nil, err
	}
	return c, signed, nil
}

// notify passes alert events to Notify and logs them.
func (s *Server) notify(events []AlertEvent) {
	for _, ev := range events {
		s.Log.Info("alert "+ev.Event, "id", ev.Alert.ID, "computer", ev.Alert.Computer,
			"hostname", ev.Alert.Hostname, "kind", ev.Alert.Kind, "level", ev.Alert.Level)
	}
	if s.Notify != nil && len(events) > 0 {
		s.Notify(events)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	err := json.NewEncoder(w).Encode(v)
	if err != nil {
		return // The client went away; nothing left to tell it.
	}
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestSize))
	if err != nil {
		writeError(w, http.StatusBadRequest, "cannot read request")
		return
	}
	var req policy.EnrollRequest
	err = json.Unmarshal(body, &req)
	if err != nil || req.Token == "" || req.CSR == "" {
		writeError(w, http.StatusBadRequest, "invalid enrollment request")
		return
	}

	now := s.Now()
	c := &Computer{Hostname: req.Hostname, OS: req.OS, CoreVersion: req.CoreVersion}
	var certDER []byte
	c.CertExpires = now.Add(s.clientValidity()).UTC().Truncate(time.Second)
	err = s.Store.Enroll(req.Token, c, now, func(id string) (string, error) {
		var issueErr error
		certDER, issueErr = s.CA.IssueClient(req.CSR, id, now, s.clientValidity())
		if issueErr != nil {
			return "", issueErr
		}
		return policy.Fingerprint(certDER), nil
	})
	switch {
	case errors.Is(err, ErrBadToken):
		s.counters.enrollRefused.Add(1)
		s.Log.Warn("enrollment with an invalid token", "remote", r.RemoteAddr, "hostname", req.Hostname)
		writeError(w, http.StatusForbidden, err.Error())
		return
	case errors.Is(err, errBadCSR):
		writeError(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		s.Log.Error("enrollment failed", "err", err)
		writeError(w, http.StatusInternalServerError, "enrollment failed")
		return
	}

	s.counters.enrollments.Add(1)
	s.Log.Info("computer enrolled", "id", c.ID, "hostname", c.Hostname, "group", c.Group, "remote", r.RemoteAddr)
	offlineKey, err := s.OfflineKey()
	if err != nil {
		// The computer is enrolled; it gets the offline key with its first
		// signed policy.
		s.Log.Error("read offline key", "err", err)
	}
	_, pub, nextPub := s.keys()
	writeJSON(w, http.StatusOK, &policy.EnrollResponse{
		ComputerID:    c.ID,
		Certificate:   string(certPEM(certDER)),
		CA:            string(certPEM(s.CA.Cert.Raw)),
		PolicyKey:     pub,
		OfflineKey:    offlineKey,
		NextPolicyKey: nextPub,
	})
}

// authenticate returns the computer of the verified client certificate.
func (s *Server) authenticate(r *http.Request) (*Computer, error) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		return nil, errNoClientCrt
	}
	cert := r.TLS.PeerCertificates[0]
	c, err := s.Store.Computer(cert.Subject.CommonName)
	if err != nil {
		return nil, err
	}
	if c.Revoked {
		return nil, errRevoked
	}
	fp := policy.Fingerprint(cert.Raw)
	switch fp {
	case c.CertFP:
		if c.PrevCertFP != "" {
			// The computer uses its renewed certificate: the previous one
			// is no longer needed.
			err = s.Store.DropPrevCert(c.ID, fp)
			if err != nil {
				s.Log.Error("drop previous client certificate", "id", c.ID, "err", err)
			}
		}
	case c.PrevCertFP:
		// A renewal whose answer did not reach the computer.
	default:
		return nil, errCertUnknown
	}
	c.UsedCertFP = fp
	return c, nil
}

// CertAlertFor returns the alert threshold for client certificates of the
// given validity: CertAlert, or a sixth of a short validity, so that the
// alert only comes when the renewal (at a third) failed.
func CertAlertFor(validity time.Duration) time.Duration {
	if validity <= 0 {
		validity = DefaultClientValidity
	}
	return min(CertAlert, validity/6) //nolint:mnd // See above.
}

func (s *Server) clientValidity() time.Duration {
	if s.ClientValidity > 0 {
		return s.ClientValidity
	}
	return DefaultClientValidity
}

func (s *Server) handlePolicy(w http.ResponseWriter, r *http.Request) {
	c, err := s.authenticate(r)
	if err != nil {
		s.counters.denied.Add(1)
		s.Log.Warn("policy request denied", "remote", r.RemoteAddr, "err", err)
		writeError(w, http.StatusForbidden, "access denied")
		return
	}
	now := s.Now()
	err = s.Store.Seen(c.ID, now)
	if err != nil {
		s.Log.Error("record last seen", "id", c.ID, "err", err)
	}

	signed, err := s.PolicyFor(c, now)
	if errors.Is(err, ErrNoSignedPolicy) {
		s.Log.Warn("no offline-signed policy for the group of a computer", "id", c.ID, "group", c.Group)
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	if err != nil {
		s.Log.Error("build policy", "id", c.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "cannot build policy")
		return
	}
	s.counters.pulls.Add(1)
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(signed) //nolint:gosec // Signed JSON policy, served as application/json.
}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	c, err := s.authenticate(r)
	if err != nil {
		s.counters.denied.Add(1)
		s.Log.Warn("report denied", "remote", r.RemoteAddr, "err", err)
		writeError(w, http.StatusForbidden, "access denied")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxReportSize+1))
	if err != nil || len(body) > maxReportSize {
		writeError(w, http.StatusBadRequest, "cannot read request or report too large")
		return
	}
	var report policy.Report
	err = json.Unmarshal(body, &report)
	if err != nil || report.Type != policy.TypeReport || CheckBlocks(report.Blocks) != nil || CheckApps(report.Apps) != nil ||
		CheckBackups(report.Backups) != nil {
		writeError(w, http.StatusBadRequest, "invalid report")
		return
	}
	if len(report.Blocks) > 0 || len(report.Apps) > 0 {
		// Keep block summaries and app lists only of groups that ask for
		// them.
		g, gerr := s.Store.Group(c.Group)
		if gerr != nil || !g.BlockSummary {
			report.Blocks, report.Apps = nil, nil
		}
	}
	if len(report.Backups) > 0 {
		// Keep only the entries the group asks for.
		g, gerr := s.Store.Group(c.Group)
		report.Backups = slices.DeleteFunc(report.Backups, func(b policy.Backup) bool {
			return gerr != nil || !slices.Contains(g.BackupApps, b.Entry)
		})
	}
	now := s.Now()
	err = s.Store.SaveReport(c.ID, &report, now)
	if err != nil {
		s.Log.Error("store report", "id", c.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "cannot store report")
		return
	}
	s.counters.reports.Add(1)
	events, err := s.Store.EvaluateReport(c, &report, now)
	if err != nil {
		s.Log.Error("evaluate alerts", "id", c.ID, "err", err)
	}
	s.notify(events)
	if len(report.Overridden) > 0 {
		s.Log.Info("policy defaults overridden locally", "id", c.ID, "hostname", c.Hostname, "settings", report.Overridden)
	}
	if len(report.Refused) > 0 {
		s.Log.Warn("client refused policy settings", "id", c.ID, "hostname", c.Hostname, "settings", report.Refused)
	}
	if report.Error != "" {
		s.Log.Warn("client reports an error", "id", c.ID, "hostname", c.Hostname, "err", report.Error)
	}
	w.WriteHeader(http.StatusNoContent)
}

// handlePolicyKey returns the public policy key and the offline key, if set,
// so that a client can check them against its pins before it uses the
// enrollment token.
func (s *Server) handlePolicyKey(w http.ResponseWriter, _ *http.Request) {
	_, pub, _ := s.keys()
	keys := map[string]string{"policyKey": pub}
	offlineKey, err := s.OfflineKey()
	if err != nil {
		s.Log.Error("read offline key", "err", err)
		writeError(w, http.StatusInternalServerError, "cannot read the offline key")
		return
	}
	if offlineKey != "" {
		keys["offlineKey"] = offlineKey
	}
	writeJSON(w, http.StatusOK, keys)
}
