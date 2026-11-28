package server

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/safing/jess"

	"github.com/safing/portmaster/mgmt/policy"
)

// Files of a policy key rotation in the data directory.
const (
	FilePolicyNextKey = "policy.next.key"
	FilePolicyNextPub = "policy.next.pub"
	FilePolicyOldKey  = "policy.old.key"
	FilePolicyOldPub  = "policy.old.pub"
)

var (
	// ErrRotationRunning is returned when a policy key rotation is started
	// while one is running.
	ErrRotationRunning = errors.New("a policy key rotation is running already; commit or abort it")
	// ErrNoRotation is returned when there is no policy key rotation to
	// commit or abort.
	ErrNoRotation = errors.New("no policy key rotation is running; start one with policy-key rotate")
)

// policyKeys holds the policy keys of the data directory.
type policyKeys struct {
	key     *jess.Signet
	pub     string
	nextPub string
	// stamp tells whether the files changed since they were read.
	stamp string
}

// keyStamp returns the modification times and sizes of the key files.
func keyStamp(dir string) string {
	var b strings.Builder
	for _, name := range []string{FilePolicyKey, FilePolicyPub, FilePolicyNextPub} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err == nil {
			_, _ = fmt.Fprintf(&b, "%s:%d:%d;", name, fi.ModTime().UnixNano(), fi.Size())
		}
	}
	return b.String()
}

// readPolicyKeys reads the policy key, its public key and the next public
// key, if a rotation is running.
func readPolicyKeys(dir string) (*policyKeys, error) {
	stamp := keyStamp(dir)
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
	keys := &policyKeys{key: pk, pub: string(trimNL(pubText)), stamp: stamp}
	nextText, err := os.ReadFile(filepath.Join(dir, FilePolicyNextPub))
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		keys.nextPub = string(trimNL(nextText))
	}
	return keys, nil
}

// keys returns the current policy key, its public key and the next public
// key. The files are read again when they changed, so that a key rotation
// started or committed on the command line takes effect without a restart.
func (s *Server) keys() (key *jess.Signet, pub, nextPub string) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	if s.Dir != "" && (s.cached == nil || s.cached.stamp != keyStamp(s.Dir)) {
		k, err := readPolicyKeys(s.Dir)
		if err != nil {
			// Keep signing with the keys in memory.
			s.Log.Error("read policy keys", "err", err)
		} else {
			s.cached = k
		}
	}
	if s.cached == nil {
		return s.PolicyKey, s.PolicyPub, ""
	}
	return s.cached.key, s.cached.pub, s.cached.nextPub
}

// PolicyKeyFP returns the fingerprint of the current policy key.
func (s *Server) PolicyKeyFP() string {
	key, _, _ := s.keys()
	fp, err := policy.KeyFingerprint(key)
	if err != nil {
		s.Log.Error("policy key fingerprint", "err", err)
	}
	return fp
}

// RotatePolicyKey creates the next policy key. From then on the policies
// name it, so that the clients accept policies signed with it; see
// RotationStatus and CommitPolicyKey.
func RotatePolicyKey(dir string) (string, error) {
	_, err := os.Stat(filepath.Join(dir, FilePolicyNextPub))
	if err == nil {
		return "", ErrRotationRunning
	}
	key, err := policy.GenerateKey("portmanagster policy")
	if err != nil {
		return "", err
	}
	secret, err := key.Backup(false)
	if err != nil {
		return "", err
	}
	pub, err := key.Export(false)
	if err != nil {
		return "", err
	}
	fp, err := policy.KeyFingerprint(key)
	if err != nil {
		return "", err
	}
	err = os.WriteFile(filepath.Join(dir, FilePolicyNextKey), []byte(secret+"\n"), 0o600)
	if err != nil {
		return "", err
	}
	// The public key last: its existence starts the rotation.
	return fp, os.WriteFile(filepath.Join(dir, FilePolicyNextPub), []byte(pub+"\n"), 0o644) //nolint:gosec // A public key.
}

// NextPolicyKeyFP returns the fingerprint of the next policy key, "" if no
// rotation is running.
func NextPolicyKeyFP(dir string) (string, error) {
	text, err := os.ReadFile(filepath.Join(dir, FilePolicyNextPub))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	key, err := jess.RecipientFromTextFormat(string(trimNL(text)))
	if err != nil {
		return "", fmt.Errorf("next policy key: %w", err)
	}
	return policy.KeyFingerprint(key)
}

// AbortPolicyKeyRotation removes the next policy key. Clients that know it
// already drop it with their next policy.
func AbortPolicyKeyRotation(dir string) error {
	err := os.Remove(filepath.Join(dir, FilePolicyNextPub))
	if errors.Is(err, os.ErrNotExist) {
		return ErrNoRotation
	}
	if err != nil {
		return err
	}
	err = os.Remove(filepath.Join(dir, FilePolicyNextKey))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// RotationRow is the state of a computer in a policy key rotation.
type RotationRow struct {
	Computer *Computer
	// Ready tells whether the last report of the computer names the next
	// policy key, so that it accepts policies signed with it.
	Ready bool
}

// RotationStatus returns the fingerprint of the next policy key and the
// state of every active computer.
func RotationStatus(store *Store, dir string) (string, []RotationRow, error) {
	next, err := NextPolicyKeyFP(dir)
	if err != nil || next == "" {
		if err == nil {
			err = ErrNoRotation
		}
		return "", nil, err
	}
	computers, err := store.Computers()
	if err != nil {
		return "", nil, err
	}
	rows := make([]RotationRow, 0, len(computers))
	for _, c := range computers {
		if c.Revoked {
			continue
		}
		r := c.Report
		ready := r != nil && (r.PolicyKeyFP == next || r.NextPolicyKeyFP == next)
		rows = append(rows, RotationRow{Computer: c, Ready: ready})
	}
	return next, rows, nil
}

// CommitPolicyKey makes the next policy key the current one; the previous
// key is kept as policy.old.key. Computers that did not learn the next key
// refuse the policies from then on and must enroll again.
func CommitPolicyKey(dir string) error {
	path := func(name string) string { return filepath.Join(dir, name) }
	_, err := os.Stat(path(FilePolicyNextKey))
	if errors.Is(err, os.ErrNotExist) {
		return ErrNoRotation
	}
	if err != nil {
		return err
	}
	for _, mv := range [][2]string{
		{FilePolicyKey, FilePolicyOldKey},
		{FilePolicyPub, FilePolicyOldPub},
		{FilePolicyNextKey, FilePolicyKey},
		{FilePolicyNextPub, FilePolicyPub},
	} {
		err = os.Rename(path(mv[0]), path(mv[1]))
		if err != nil {
			return fmt.Errorf("move %s to %s: %w", mv[0], mv[1], err)
		}
	}
	return nil
}
