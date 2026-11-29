package server

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func backupFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestBackupRun(t *testing.T) {
	t.Parallel()
	s, _ := newTestServer(t)
	ctx := context.Background()
	out := filepath.Join(t.TempDir(), "backups")
	start := time.Date(2026, 11, 1, 2, 30, 0, 0, time.UTC)
	var log bytes.Buffer

	if _, err := BackupRun(ctx, s.Dir, BackupRunOptions{}); !errors.Is(err, ErrBackupTarget) { //nolint:noinlineerr // Table of checks.
		t.Fatalf("no target: %v", err)
	}
	if _, err := BackupRun(ctx, s.Dir, BackupRunOptions{OutDir: out, Suffix: "/../x"}); !errors.Is(err, ErrBackupSuffix) { //nolint:noinlineerr // Table of checks.
		t.Fatalf("bad suffix: %v", err)
	}

	// Four daily runs with --keep 3: the oldest goes, a foreign file stays.
	if err := os.MkdirAll(out, 0o700); err != nil { //nolint:noinlineerr // Test setup.
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "notes.txt"), []byte("x"), 0o600); err != nil { //nolint:noinlineerr // Test setup.
		t.Fatal(err)
	}
	for day := range 4 {
		res, err := BackupRun(ctx, s.Dir, BackupRunOptions{OutDir: out, Keep: 3, Now: start.AddDate(0, 0, day), Output: &log})
		if err != nil {
			t.Fatalf("day %d: %v", day, err)
		}
		if day == 3 && !slices.Equal(res.Removed, []string{"portmanagster-20261101-023000.tgz"}) {
			t.Fatalf("removed: %v", res.Removed)
		}
	}
	want := []string{"notes.txt", "portmanagster-20261102-023000.tgz", "portmanagster-20261103-023000.tgz", "portmanagster-20261104-023000.tgz"}
	if got := backupFiles(t, out); !slices.Equal(got, want) {
		t.Fatalf("files: %v", got)
	}
	f, err := os.Open(filepath.Join(out, want[3]))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err = VerifyBackup(f); err != nil { //nolint:noinlineerr // Check.
		t.Fatalf("stored file: %v", err)
	}
	if fi, _ := f.Stat(); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}

	// Filter with suffix and pipe: the filter output is stored, the pipe
	// gets the plain backup and its name.
	piped := filepath.Join(t.TempDir(), "piped")
	res, err := BackupRun(ctx, s.Dir, BackupRunOptions{
		OutDir: out, Keep: 1, Filter: "tr -d '\\000' | wc -c", Suffix: ".count",
		Pipe: `cat >"` + piped + `"; echo "$PORTMANAGSTER_BACKUP_NAME" >"` + piped + `.name"`,
		Now:  start.AddDate(0, 0, 5), Output: &log, Stdout: &log,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.File != filepath.Join(out, "portmanagster-20261106-023000.tgz.count") || len(res.Removed) != 0 {
		t.Fatalf("filter run: %+v", res)
	}
	if data, _ := os.ReadFile(piped + ".name"); string(data) != "portmanagster-20261106-023000.tgz.count\n" {
		t.Fatalf("name: %q", data)
	}
	p, err := os.Open(piped)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	if _, err = VerifyBackup(p); err != nil { //nolint:noinlineerr // Check.
		t.Fatalf("piped backup: %v", err)
	}
	// The plain files are not counted for --keep with another suffix.
	if got := backupFiles(t, out); len(got) != 5 {
		t.Fatalf("files after filter run: %v", got)
	}

	// A failing filter leaves no file; a failing pipe fails the run.
	if _, err = BackupRun(ctx, s.Dir, BackupRunOptions{ //nolint:noinlineerr // Check.
		OutDir: out, Filter: "exit 3", Suffix: ".x", Now: start.AddDate(0, 0, 6), Output: &log,
	}); err == nil {
		t.Fatal("failing filter: no error")
	}
	if _, err = BackupRun(ctx, s.Dir, BackupRunOptions{Pipe: "cat >/dev/null; exit 4", Output: &log, Stdout: &log}); err == nil { //nolint:noinlineerr // Check.
		t.Fatal("failing pipe: no error")
	}
	if got := backupFiles(t, out); len(got) != 5 {
		t.Fatalf("files after failures: %v", got)
	}

	// A broken database fails before anything is stored.
	if err = os.WriteFile(filepath.Join(s.Dir, FileDB), []byte("not a database"), 0o600); err != nil { //nolint:noinlineerr // Test setup.
		t.Fatal(err)
	}
	if _, err = BackupRun(ctx, s.Dir, BackupRunOptions{OutDir: out, Now: start.AddDate(0, 0, 7), Output: &log}); err == nil { //nolint:noinlineerr // Check.
		t.Fatal("broken database: no error")
	}
	if got := backupFiles(t, out); len(got) != 5 {
		t.Fatalf("files after a broken backup: %v", got)
	}
}
