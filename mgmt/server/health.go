package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"strings"
	"time"

	"zombiezen.com/go/sqlite"
	"zombiezen.com/go/sqlite/sqlitex"
)

// Levels of a health check, with the exit codes of the Nagios plugin
// convention (as portmaster-core status --check).
const (
	HealthOK       = "OK"
	HealthWarning  = "WARNING"
	HealthCritical = "CRITICAL"
	HealthUnknown  = "UNKNOWN"
)

// healthExit are the exit codes of the levels.
var healthExit = map[string]int{HealthOK: 0, HealthWarning: 1, HealthCritical: 2, HealthUnknown: 3}

// Names of the checks.
const (
	checkDB         = "database"
	checkClientCert = "client certificates"
	checkBackupName = "backup"
	checkAPIName    = "client API"
)

// metaLastBackup is the meta key of the time of the last backup.
const metaLastBackup = "last_backup"

// HealthCheck is the result of one check.
type HealthCheck struct {
	Name    string `json:"name"`
	Level   string `json:"level"`
	Message string `json:"message"`
}

// HealthOptions configure CheckHealth.
type HealthOptions struct {
	Now time.Time
	// MaxBackupAge raises a warning when the last backup is older; 0 turns
	// the check off.
	MaxBackupAge time.Duration
	// URL is the client API to call (GET /v1/policy-key, the certificate
	// checked against the CA); empty turns the check off.
	URL string
	// Timeout of the call; default 10s.
	Timeout time.Duration
}

// CheckHealth checks the server: the data directory and database, the CA and
// server certificate, the client certificates, the last backup and,
// optionally, that the client API answers.
func CheckHealth(ctx context.Context, dir string, o HealthOptions) []HealthCheck {
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	s, err := Load(dir, nil)
	if err != nil {
		return []HealthCheck{{Name: "data", Level: HealthCritical, Message: err.Error()}}
	}
	defer func() { _ = s.Store.Close() }()
	checks := []HealthCheck{s.Store.checkDatabase()}

	ca, srv, err := ServerCerts(dir)
	if err != nil {
		checks = append(checks, HealthCheck{Name: "certificates", Level: HealthCritical, Message: err.Error()})
	} else {
		checks = append(checks, certCheck("CA", ca.NotAfter, o.Now), certCheck("server certificate", srv.NotAfter, o.Now))
	}
	checks = append(checks, s.Store.checkClientCerts(o.Now), s.Store.checkBackup(o.MaxBackupAge, o.Now))
	if o.URL != "" && ca != nil {
		checks = append(checks, checkAPI(ctx, o, ca))
	}
	return checks
}

// HealthResult returns the exit code and a summary line: the worst level and
// the messages of the checks that are not OK.
func HealthResult(checks []HealthCheck) (int, string) {
	worst := HealthOK
	var problems []string
	for _, c := range checks {
		if healthExit[c.Level] > healthExit[worst] {
			worst = c.Level
		}
		if c.Level != HealthOK {
			problems = append(problems, c.Name+": "+c.Message)
		}
	}
	if len(problems) == 0 {
		return 0, fmt.Sprintf("%s - %d checks passed", HealthOK, len(checks))
	}
	return healthExit[worst], worst + " - " + strings.Join(problems, "; ")
}

func certCheck(name string, notAfter, now time.Time) HealthCheck {
	left := notAfter.Sub(now)
	days := int(left.Hours() / 24)
	switch {
	case left <= 0:
		return HealthCheck{Name: name, Level: HealthCritical, Message: "expired on " + notAfter.UTC().Format(time.DateOnly)}
	case left < ServerCertWarn:
		msg := fmt.Sprintf("expires in %d days", days)
		if name == "server certificate" {
			msg += " (cert renew-server)"
		}
		return HealthCheck{Name: name, Level: HealthWarning, Message: msg}
	default:
		return HealthCheck{Name: name, Level: HealthOK, Message: fmt.Sprintf("valid for %d days", days)}
	}
}

func (s *Store) checkDatabase() HealthCheck {
	s.mu.Lock()
	defer s.mu.Unlock()
	var results []string
	err := sqlitex.Execute(s.conn, `PRAGMA quick_check`, &sqlitex.ExecOptions{
		ResultFunc: func(stmt *sqlite.Stmt) error {
			results = append(results, stmt.ColumnText(0))
			return nil
		},
	})
	switch {
	case err != nil:
		return HealthCheck{Name: checkDB, Level: HealthCritical, Message: err.Error()}
	case len(results) != 1 || results[0] != "ok":
		return HealthCheck{Name: checkDB, Level: HealthCritical, Message: "quick_check: " + strings.Join(results, ", ")}
	default:
		return HealthCheck{Name: checkDB, Level: HealthOK, Message: "ok"}
	}
}

func (s *Store) checkClientCerts(now time.Time) HealthCheck {
	computers, err := s.Computers()
	if err != nil {
		return HealthCheck{Name: checkClientCert, Level: HealthUnknown, Message: err.Error()}
	}
	var due []string
	for _, c := range computers {
		if !c.Revoked && !c.CertExpires.IsZero() && c.CertExpires.Sub(now) < s.certAlert() {
			due = append(due, c.Hostname)
		}
	}
	if len(due) == 0 {
		return HealthCheck{Name: checkClientCert, Level: HealthOK, Message: "none due"}
	}
	return HealthCheck{
		Name: checkClientCert, Level: HealthWarning,
		Message: fmt.Sprintf("%d not renewed before their end (%s)", len(due), strings.Join(firstN(due, 5), ", ")),
	}
}

func firstN(list []string, n int) []string {
	if len(list) <= n {
		return list
	}
	return append(list[:n:n], "...")
}

func (s *Store) checkBackup(maxAge time.Duration, now time.Time) HealthCheck {
	last, err := s.LastBackup()
	switch {
	case err != nil:
		return HealthCheck{Name: checkBackupName, Level: HealthUnknown, Message: err.Error()}
	case maxAge <= 0:
		msg := "not checked"
		if !last.IsZero() {
			msg = "last " + last.UTC().Format(time.DateTime) + " UTC, not checked"
		}
		return HealthCheck{Name: checkBackupName, Level: HealthOK, Message: msg}
	case last.IsZero():
		return HealthCheck{Name: checkBackupName, Level: HealthWarning, Message: "no backup recorded (backup create)"}
	case now.Sub(last) > maxAge:
		return HealthCheck{
			Name: checkBackupName, Level: HealthWarning,
			Message: fmt.Sprintf("last backup %s ago", now.Sub(last).Truncate(time.Minute)),
		}
	default:
		return HealthCheck{Name: checkBackupName, Level: HealthOK, Message: fmt.Sprintf("last backup %s ago", now.Sub(last).Truncate(time.Minute))}
	}
}

func checkAPI(ctx context.Context, o HealthOptions, ca *x509.Certificate) HealthCheck {
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	client := &http.Client{Transport: &http.Transport{
		Proxy:           nil,
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
	}}
	url := strings.TrimSuffix(o.URL, "/") + "/v1/policy-key"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return HealthCheck{Name: checkAPIName, Level: HealthUnknown, Message: err.Error()}
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return HealthCheck{Name: checkAPIName, Level: HealthCritical, Message: err.Error()}
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return HealthCheck{Name: checkAPIName, Level: HealthCritical, Message: url + ": " + resp.Status}
	}
	return HealthCheck{Name: checkAPIName, Level: HealthOK, Message: fmt.Sprintf("answers in %s", time.Since(start).Truncate(time.Millisecond))}
}

// certAlert returns the time before its end from which a client
// certificate that was not renewed counts as due.
func (s *Store) certAlert() time.Duration {
	if s.CertAlert > 0 {
		return s.CertAlert
	}
	return CertAlert
}

// RecordBackup stores the time of a backup, for the health check and the
// metrics.
func (s *Store) RecordBackup(now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.exec(`INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value`,
		metaLastBackup, now.Unix())
}

// LastBackup returns the time of the last backup, zero if none was recorded.
func (s *Store) LastBackup() (time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var last int64
	err := sqlitex.Execute(s.conn, `SELECT value FROM meta WHERE key = ?`, &sqlitex.ExecOptions{
		Args: []any{metaLastBackup},
		ResultFunc: func(stmt *sqlite.Stmt) error {
			last = stmt.ColumnInt64(0)
			return nil
		},
	})
	if err != nil || last == 0 {
		return time.Time{}, err
	}
	return time.Unix(last, 0).UTC(), nil
}
