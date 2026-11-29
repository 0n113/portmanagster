package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// BackupFilePrefix starts the names of the files BackupRun writes.
const BackupFilePrefix = "portmanagster-"

// BackupWarn is the age of the last backup from which the admin UI warns.
const BackupWarn = 48 * time.Hour

// ErrBackupTarget is returned when BackupRun has neither a directory nor a
// command to write to.
var ErrBackupTarget = errors.New("no --out-dir and no --pipe")

// ErrBackupSuffix is returned for a suffix with a path separator.
var ErrBackupSuffix = errors.New("the suffix must not contain a path separator")

// BackupRunOptions configure BackupRun.
type BackupRunOptions struct {
	// OutDir receives the file portmanagster-YYYYMMDD-HHMMSS.tgz[Suffix].
	OutDir string
	// Keep is the number of files kept in OutDir; older ones are removed.
	// 0 keeps all.
	Keep int
	// Filter is a shell command that gets the backup on stdin and writes
	// the file in OutDir on stdout, e.g. "age -r age1...".
	Filter string
	// Suffix is appended to the file name, e.g. ".age" for Filter.
	Suffix string
	// Pipe is a shell command that gets the verified backup on stdin, e.g.
	// "restic backup --stdin --stdin-filename $PORTMANAGSTER_BACKUP_NAME".
	Pipe string
	// Now names the file; default time.Now.
	Now time.Time
	// Stdout receives the standard output of Pipe; default os.Stdout.
	Stdout io.Writer
	// Output receives the error output of the commands; default os.Stderr.
	Output io.Writer
}

// BackupRunResult describes a run.
type BackupRunResult struct {
	Manifest *BackupManifest
	// File is the written file in OutDir, empty without OutDir.
	File string
	// Removed are the files removed for Keep.
	Removed []string
}

// BackupRun writes a backup of dir, verifies it, and only then stores it in
// OutDir (through Filter) and hands it to Pipe. Old files beyond Keep are
// removed after a successful run. It is the job of the backup timer.
func BackupRun(ctx context.Context, dir string, o BackupRunOptions) (*BackupRunResult, error) {
	if o.OutDir == "" && o.Pipe == "" {
		return nil, ErrBackupTarget
	}
	if strings.ContainsAny(o.Suffix, `/\`) {
		return nil, ErrBackupSuffix
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	if o.Output == nil {
		o.Output = os.Stderr
	}
	if o.Stdout == nil {
		o.Stdout = os.Stdout
	}
	name := BackupFilePrefix + o.Now.UTC().Format("20060102-150405") + ".tgz" + o.Suffix

	tmpDir := o.OutDir
	if tmpDir != "" {
		err := os.MkdirAll(tmpDir, 0o700)
		if err != nil {
			return nil, err
		}
	}
	tmp, err := os.CreateTemp(tmpDir, ".portmanagster-backup-*.tmp")
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
	}()
	m, err := Backup(dir, tmp, o.Now)
	if err != nil {
		return nil, fmt.Errorf("backup: %w", err)
	}
	err = tmp.Sync()
	if err != nil {
		return nil, err
	}
	err = rewind(tmp)
	if err != nil {
		return nil, err
	}
	_, err = VerifyBackup(tmp)
	if err != nil {
		return nil, fmt.Errorf("verify: %w", err)
	}
	res := &BackupRunResult{Manifest: m}

	if o.OutDir != "" {
		res.File = filepath.Join(o.OutDir, name)
		err = writeBackupFile(ctx, tmp, res.File, o, name)
		if err != nil {
			return nil, err
		}
	}
	if o.Pipe != "" {
		err = rewind(tmp)
		if err == nil {
			err = runBackupCommand(ctx, o.Pipe, tmp, o.Stdout, o.Output, name)
		}
		if err != nil {
			return res, fmt.Errorf("pipe: %w", err)
		}
	}
	if o.OutDir != "" && o.Keep > 0 {
		res.Removed, err = pruneBackups(o.OutDir, o.Suffix, o.Keep)
		if err != nil {
			return res, fmt.Errorf("keep: %w", err)
		}
	}
	return res, nil
}

func rewind(f *os.File) error {
	_, err := f.Seek(0, io.SeekStart)
	return err
}

// writeBackupFile stores the verified backup as path, through the filter if
// there is one.
func writeBackupFile(ctx context.Context, tmp *os.File, path string, o BackupRunOptions, name string) error {
	if o.Filter == "" {
		// The temporary file is removed at the end; the link stays.
		if os.Link(tmp.Name(), path) == nil {
			return nil
		}
		// No hard links on this file system: copy.
	}
	err := rewind(tmp)
	if err != nil {
		return err
	}
	part := path + ".part"
	out, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if o.Filter == "" {
		_, err = io.Copy(out, tmp)
	} else {
		err = runBackupCommand(ctx, o.Filter, tmp, out, o.Output, name)
	}
	err = errors.Join(err, out.Sync(), out.Close())
	if err == nil {
		// Like os.Link: never replace a file.
		_, statErr := os.Lstat(path)
		if statErr == nil {
			err = os.ErrExist
		} else {
			err = os.Rename(part, path)
		}
	}
	if err != nil {
		_ = os.Remove(part)
		if o.Filter != "" {
			return fmt.Errorf("filter: %w", err)
		}
		return err
	}
	return nil
}

// runBackupCommand runs cmd with sh, the backup on stdin and its name in
// PORTMANAGSTER_BACKUP_NAME.
func runBackupCommand(ctx context.Context, cmd string, stdin io.Reader, stdout, stderr io.Writer, name string) error {
	c := exec.CommandContext(ctx, "/bin/sh", "-c", cmd) //nolint:gosec // The command is the admin's configuration.
	c.Stdin = stdin
	c.Stdout = stdout
	c.Stderr = stderr
	c.Env = append(os.Environ(), "PORTMANAGSTER_BACKUP_NAME="+name)
	return c.Run()
}

// pruneBackups removes the oldest backup files in dir beyond keep. Only
// files named like the ones BackupRun writes with this suffix count.
func pruneBackups(dir, suffix string, keep int) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		n := e.Name()
		if !e.Type().IsRegular() || !strings.HasPrefix(n, BackupFilePrefix) || !strings.HasSuffix(n, ".tgz"+suffix) {
			continue
		}
		// The time stamp: 15 characters between the prefix and the suffix.
		if len(n) != len(BackupFilePrefix)+len("20060102-150405.tgz")+len(suffix) {
			continue
		}
		names = append(names, n)
	}
	if len(names) <= keep {
		return nil, nil
	}
	slices.Sort(names)
	var removed []string
	for _, n := range names[:len(names)-keep] {
		err := os.Remove(filepath.Join(dir, n))
		if err != nil {
			return removed, err
		}
		removed = append(removed, n)
	}
	return removed, nil
}
