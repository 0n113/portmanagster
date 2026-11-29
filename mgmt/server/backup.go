package server

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"zombiezen.com/go/sqlite"
	"zombiezen.com/go/sqlite/sqlitex"
)

const (
	backupManifest = "manifest.json"
	backupFormat   = 1
	// maxBackupFile limits a file in a backup when it is restored.
	maxBackupFile = 16 << 30
)

// requiredFiles must be in every data directory and backup.
var requiredFiles = []string{FileCACert, FileCAKey, FileServerCert, FileServerKey, FilePolicyKey, FilePolicyPub, FileDB}

// optionalFiles are in a backup if they exist.
var optionalFiles = []string{
	FilePolicyNextKey, FilePolicyNextPub, FilePolicyOldKey, FilePolicyOldPub,
	FileServerOldCert, FileServerOldKey, FileOfflinePub, FileOfflineChain,
}

// publicFiles are restored readable for all; the others only for the owner.
var publicFiles = []string{FileCACert, FileServerCert, FilePolicyPub, FilePolicyNextPub, FilePolicyOldPub, FileServerOldCert, FileOfflinePub, FileOfflineChain}

var (
	errBackupFile    = errors.New("unexpected file in the backup")
	errBackupMissing = errors.New("file missing in the backup")
	errBackupHash    = errors.New("file in the backup does not match the manifest")
	errBackupFormat  = errors.New("unknown backup format")
	errDirNotEmpty   = errors.New("the data directory exists and is not empty")
	errIntegrity     = errors.New("database integrity check failed")
)

// BackupManifest describes a backup.
type BackupManifest struct {
	Format  int               `json:"format"`
	Created time.Time         `json:"created"`
	Files   map[string]string `json:"files"`
}

// Backup writes a backup of the data directory as tar.gz to w: the keys and
// certificates and a consistent copy of the database, taken while the server
// may be running. The backup holds the secrets of the server; store it like
// them.
func Backup(dir string, w io.Writer, now time.Time) (*BackupManifest, error) {
	tmp, err := os.MkdirTemp("", "portmanagster-backup-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	// A consistent copy of the database, also with the server running.
	store, err := OpenStore(filepath.Join(dir, FileDB))
	if err != nil {
		return nil, err
	}
	err = store.copyTo(filepath.Join(tmp, FileDB))
	_ = store.Close()
	if err != nil {
		return nil, fmt.Errorf("copy the database: %w", err)
	}

	m := &BackupManifest{Format: backupFormat, Created: now.UTC().Truncate(time.Second), Files: map[string]string{}}
	paths := map[string]string{FileDB: filepath.Join(tmp, FileDB)}
	for _, name := range append(slices.Clone(requiredFiles), optionalFiles...) {
		if name == FileDB {
			continue
		}
		path := filepath.Join(dir, name)
		_, err := os.Stat(path)
		if errors.Is(err, os.ErrNotExist) && !slices.Contains(requiredFiles, name) {
			continue
		}
		if err != nil {
			return nil, err
		}
		paths[name] = path
	}
	names := make([]string, 0, len(paths))
	for name, path := range paths {
		sum, err := fileHash(path)
		if err != nil {
			return nil, err
		}
		m.Files[name] = sum
		names = append(names, name)
	}
	slices.Sort(names)

	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	manifest, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	err = writeTarFile(tw, backupManifest, manifest, m.Created)
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		data, err := os.ReadFile(paths[name])
		if err != nil {
			return nil, err
		}
		err = writeTarFile(tw, name, data, m.Created)
		if err != nil {
			return nil, err
		}
	}
	err = tw.Close()
	if err != nil {
		return nil, err
	}
	return m, gz.Close()
}

func writeTarFile(tw *tar.Writer, name string, data []byte, at time.Time) error {
	err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), ModTime: at, Typeflag: tar.TypeReg})
	if err != nil {
		return err
	}
	_, err = tw.Write(data)
	return err
}

func fileHash(path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec // Fixed file names in the data directory.
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	_, err = io.Copy(h, f)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// copyTo writes a consistent copy of the database to path.
func (s *Store) copyTo(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.exec(`VACUUM INTO ?`, path)
}

// Restore restores a backup into dir, which must not exist or be empty. The
// files are checked against the manifest, and the restored directory is
// loaded and its database checked before it is put in place.
func Restore(r io.Reader, dir string) (*BackupManifest, error) {
	entries, err := os.ReadDir(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	case len(entries) > 0:
		return nil, errDirNotEmpty
	default:
		// An empty directory is kept: it may be a mount point, e.g. the
		// volume of a container.
		return restoreInto(r, dir)
	}
	parent := filepath.Dir(filepath.Clean(dir))
	err = os.MkdirAll(parent, 0o755) //nolint:gosec // The parent, e.g. /var/lib.
	if err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp(parent, ".portmanagster-restore-")
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			_ = os.RemoveAll(tmp)
		}
	}()
	m, err := extractBackup(r, tmp)
	if err != nil {
		return nil, err
	}
	err = CheckDataDir(tmp)
	if err != nil {
		return nil, err
	}
	err = os.Rename(tmp, dir)
	if err != nil {
		return nil, err
	}
	keep = true
	return m, nil
}

// restoreInto restores a backup into the existing empty directory dir: into
// a temporary directory inside it first, then the checked files are moved up.
func restoreInto(r io.Reader, dir string) (*BackupManifest, error) {
	tmp, err := os.MkdirTemp(dir, ".portmanagster-restore-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	m, err := extractBackup(r, tmp)
	if err != nil {
		return nil, err
	}
	err = CheckDataDir(tmp)
	if err != nil {
		return nil, err
	}
	files, err := os.ReadDir(tmp)
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		err = os.Rename(filepath.Join(tmp, f.Name()), filepath.Join(dir, f.Name()))
		if err != nil {
			return nil, err
		}
	}
	return m, nil
}

// VerifyBackup restores a backup into a temporary directory and checks it.
func VerifyBackup(r io.Reader) (*BackupManifest, error) {
	tmp, err := os.MkdirTemp("", "portmanagster-verify-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	m, err := extractBackup(r, tmp)
	if err != nil {
		return nil, err
	}
	return m, CheckDataDir(tmp)
}

// extractBackup writes the files of a backup into the empty directory dir
// and checks them against the manifest.
func extractBackup(r io.Reader, dir string) (*BackupManifest, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("read backup: %w", err)
	}
	tr := tar.NewReader(gz)
	allowed := append(slices.Clone(requiredFiles), optionalFiles...)
	var m *BackupManifest
	sums := map[string]string{}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read backup: %w", err)
		}
		if h.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("%w: %q", errBackupFile, h.Name)
		}
		if h.Name == backupManifest {
			m = &BackupManifest{}
			err = json.NewDecoder(io.LimitReader(tr, 1<<20)).Decode(m)
			if err != nil {
				return nil, fmt.Errorf("read manifest: %w", err)
			}
			continue
		}
		// Only the known file names: no paths, nothing outside dir.
		if !slices.Contains(allowed, h.Name) {
			return nil, fmt.Errorf("%w: %q", errBackupFile, h.Name)
		}
		mode := os.FileMode(0o600)
		if slices.Contains(publicFiles, h.Name) {
			mode = 0o644
		}
		f, err := os.OpenFile(filepath.Join(dir, h.Name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode) //nolint:gosec // Name checked above.
		if err != nil {
			return nil, err
		}
		hash := sha256.New()
		_, err = io.Copy(io.MultiWriter(f, hash), io.LimitReader(tr, maxBackupFile))
		closeErr := f.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
		sums[h.Name] = hex.EncodeToString(hash.Sum(nil))
	}
	if m == nil || m.Format != backupFormat {
		return nil, errBackupFormat
	}
	for name, sum := range m.Files {
		if sums[name] != sum {
			return nil, fmt.Errorf("%w: %s", errBackupHash, name)
		}
	}
	for name := range sums {
		if _, ok := m.Files[name]; !ok {
			return nil, fmt.Errorf("%w: %s not in the manifest", errBackupFile, name)
		}
	}
	for _, name := range requiredFiles {
		if _, ok := sums[name]; !ok {
			return nil, fmt.Errorf("%w: %s", errBackupMissing, name)
		}
	}
	return m, nil
}

// CheckDataDir loads a data directory and checks the integrity of its
// database.
func CheckDataDir(dir string) error {
	srv, err := Load(dir, nil)
	if err != nil {
		return err
	}
	defer func() { _ = srv.Store.Close() }()
	return srv.Store.integrityCheck()
}

func (s *Store) integrityCheck() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	result := ""
	err := sqlitex.Execute(s.conn, `PRAGMA integrity_check`, &sqlitex.ExecOptions{
		ResultFunc: func(stmt *sqlite.Stmt) error {
			if result == "" {
				result = stmt.ColumnText(0)
			}
			return nil
		},
	})
	if err != nil {
		return err
	}
	if result != "ok" {
		return fmt.Errorf("%w: %s", errIntegrity, result)
	}
	return nil
}
