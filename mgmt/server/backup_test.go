package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBackupRestore(t *testing.T) {
	t.Parallel()
	s, _ := newTestServer(t)
	now := time.Now()
	if err := s.Store.CreateGroup(groupOffice, now); err != nil { //nolint:noinlineerr // Test setup.
		t.Fatal(err)
	}
	_, pub := offlineKeys(t)
	if _, err := SetOfflineKey(s.Dir, pub); err != nil { //nolint:noinlineerr // Test setup.
		t.Fatal(err)
	}

	var buf bytes.Buffer
	m, err := Backup(s.Dir, &buf, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Files[FileOfflinePub]; !ok || len(m.Files) != len(requiredFiles)+1 {
		t.Fatalf("manifest: %v", m.Files)
	}
	backup := buf.Bytes()
	if _, err := VerifyBackup(bytes.NewReader(backup)); err != nil { //nolint:noinlineerr // Table of checks.
		t.Fatalf("verify: %v", err)
	}

	dir := filepath.Join(t.TempDir(), "restored")
	if _, err := Restore(bytes.NewReader(backup), dir); err != nil { //nolint:noinlineerr // Table of checks.
		t.Fatal(err)
	}
	restored, err := Load(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = restored.Store.Close() }()
	if _, err := restored.Store.Group(groupOffice); err != nil { //nolint:noinlineerr // Table of checks.
		t.Fatalf("group after restore: %v", err)
	}
	if restored.ServerFP() != s.ServerFP() || restored.PolicyKeyFP() != s.PolicyKeyFP() {
		t.Fatal("keys differ after restore")
	}
	fi, _ := os.Stat(dir)
	key, _ := os.Stat(filepath.Join(dir, FileCAKey))
	if fi.Mode().Perm() != 0o700 || key.Mode().Perm() != 0o600 {
		t.Fatalf("modes: dir %v, key %v", fi.Mode(), key.Mode())
	}

	// Never over an existing data directory.
	if _, err := Restore(bytes.NewReader(backup), dir); !errors.Is(err, errDirNotEmpty) { //nolint:noinlineerr // Table of checks.
		t.Fatalf("restore over data: %v", err)
	}

	// An existing empty directory (a mount point) is kept and filled.
	mount := filepath.Join(t.TempDir(), "volume")
	if err := os.Mkdir(mount, 0o750); err != nil { //nolint:noinlineerr // Test setup.
		t.Fatal(err)
	}
	if _, err := Restore(bytes.NewReader(backup), mount); err != nil { //nolint:noinlineerr // Table of checks.
		t.Fatalf("restore into empty directory: %v", err)
	}
	entries, _ := os.ReadDir(mount)
	for _, e := range entries {
		if e.IsDir() {
			t.Fatalf("left over: %s", e.Name())
		}
	}
	inMount, err := Load(mount, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = inMount.Store.Close() }()
	if inMount.ServerFP() != s.ServerFP() {
		t.Fatal("keys differ after restore into empty directory")
	}
}

// tarGz builds a backup with the given files.
func tarGz(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, data := range files {
		if err := writeTarFile(tw, name, data, time.Now()); err != nil { //nolint:noinlineerr // Test setup.
			t.Fatal(err)
		}
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func TestRestoreRefusesBadBackups(t *testing.T) {
	t.Parallel()
	for name, files := range map[string]map[string][]byte{
		"path outside":   {"../evil": []byte("x")},
		"unknown file":   {"authorized_keys": []byte("x")},
		"no manifest":    {FileCACert: []byte("x")},
		"hash mismatch":  {backupManifest: []byte(`{"format":1,"files":{"ca.crt":"00"}}`), FileCACert: []byte("x")},
		"missing files":  {backupManifest: []byte(`{"format":1,"files":{}}`)},
		"unknown format": {backupManifest: []byte(`{"format":9,"files":{}}`)},
	} {
		dir := filepath.Join(t.TempDir(), "data")
		_, err := Restore(bytes.NewReader(tarGz(t, files)), dir)
		if err == nil {
			t.Errorf("%s: restored", name)
		}
		_, err = os.Stat(dir)
		if err == nil {
			t.Errorf("%s: data directory left behind", name)
		}
	}
}
