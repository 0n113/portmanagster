package server

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/safing/portmaster/mgmt/policy"
)

// Files of the previous server certificate, kept after a renewal.
const (
	FileServerOldCert = "server.old.crt"
	FileServerOldKey  = "server.old.key"
)

// ServerCertWarn is how long before its expiry the server warns about the
// server certificate.
const ServerCertWarn = 60 * 24 * time.Hour

var errCAExpires = errors.New("the CA expires before the new server certificate; a CA renewal is not supported yet")

// serverCertState is the server certificate loaded from the data directory.
type serverCertState struct {
	cert  tls.Certificate
	stamp string
}

func certStamp(dir string) string {
	return fileStamp(dir, FileServerCert, FileServerKey)
}

// fileStamp returns the modification times and sizes of files.
func fileStamp(dir string, names ...string) string {
	var b strings.Builder
	for _, name := range names {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err == nil {
			_, _ = fmt.Fprintf(&b, "%s:%d:%d;", name, fi.ModTime().UnixNano(), fi.Size())
		}
	}
	return b.String()
}

// currentCert returns the server certificate. The files are read again when
// they changed, so that a renewal on the command line takes effect without a
// restart.
func (s *Server) currentCert() tls.Certificate {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	if s.Dir == "" {
		return s.ServerCert
	}
	stamp := certStamp(s.Dir)
	if s.certState != nil && s.certState.stamp == stamp {
		return s.certState.cert
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(s.Dir, FileServerCert), filepath.Join(s.Dir, FileServerKey))
	if err != nil {
		// Possibly between writing the certificate and the key.
		s.Log.Error("read server certificate", "err", err)
		if s.certState != nil {
			return s.certState.cert
		}
		return s.ServerCert
	}
	s.certState = &serverCertState{cert: cert, stamp: stamp}
	return cert
}

// ServerFP returns the fingerprint of the current server certificate.
func (s *Server) ServerFP() string {
	cert := s.currentCert()
	return policy.Fingerprint(cert.Certificate[0])
}

// ServerCerts returns the CA and the server certificate of the data
// directory.
func ServerCerts(dir string) (ca, srv *x509.Certificate, err error) {
	ca, err = readCert(filepath.Join(dir, FileCACert))
	if err != nil {
		return nil, nil, err
	}
	srv, err = readCert(filepath.Join(dir, FileServerCert))
	if err != nil {
		return nil, nil, err
	}
	return ca, srv, nil
}

// CertHosts returns the DNS names and IP addresses of a certificate.
func CertHosts(cert *x509.Certificate) []string {
	hosts := append([]string{}, cert.DNSNames...)
	for _, ip := range cert.IPAddresses {
		hosts = append(hosts, ip.String())
	}
	return hosts
}

// RenewServerCert issues a new server certificate from the CA for the given
// hosts (the ones of the current certificate if empty). The previous one is
// kept as server.old.crt. Clients check the server against the CA and the
// host name, so they accept the new certificate; only enroll commands with
// the old fingerprint stop working. It returns the new certificate.
func RenewServerCert(dir string, hosts []string, now time.Time) (*x509.Certificate, error) {
	caCert, err := readCert(filepath.Join(dir, FileCACert))
	if err != nil {
		return nil, err
	}
	caKey, err := readKey(filepath.Join(dir, FileCAKey))
	if err != nil {
		return nil, err
	}
	if len(hosts) == 0 {
		current, err := readCert(filepath.Join(dir, FileServerCert))
		if err != nil {
			return nil, err
		}
		hosts = CertHosts(current)
	}
	for _, h := range hosts {
		if h == "" || (net.ParseIP(h) == nil && len(h) > 253) {
			return nil, fmt.Errorf("%w: %q", errNoHostname, h)
		}
	}
	ca := &CA{Cert: caCert, Key: caKey}
	der, key, err := ca.IssueServer(hosts, now)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	if cert.NotAfter.After(caCert.NotAfter) {
		return nil, errCAExpires
	}
	kp, err := keyPEM(key)
	if err != nil {
		return nil, err
	}
	path := func(name string) string { return filepath.Join(dir, name) }
	for _, mv := range [][2]string{{FileServerCert, FileServerOldCert}, {FileServerKey, FileServerOldKey}} {
		data, err := os.ReadFile(path(mv[0]))
		if err != nil {
			return nil, err
		}
		mode := os.FileMode(0o644)
		if mv[0] == FileServerKey {
			mode = 0o600
		}
		err = os.WriteFile(path(mv[1]), data, mode) //nolint:gosec // Fixed file names in the data directory.
		if err != nil {
			return nil, err
		}
	}
	// The key first: the server keeps the certificate in memory until both
	// files match.
	err = writeFileAtomic(path(FileServerKey), kp, 0o600)
	if err != nil {
		return nil, err
	}
	return cert, writeFileAtomic(path(FileServerCert), certPEM(der), 0o644)
}
