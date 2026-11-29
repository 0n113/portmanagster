package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/safing/portmaster/mgmt/server"
)

var (
	backupOut    string
	backupRunOpt server.BackupRunOptions
)

var backupCmd = &cobra.Command{
	Use:   "backup",
	Short: "Back up and check the data directory",
}

var backupCreateCmd = &cobra.Command{
	Use:   "create --out FILE",
	Short: "Write a backup of the data directory (also while the server runs)",
	Long: `Write a backup of the data directory as tar.gz: the CA, the server
certificate, the policy and offline keys and a consistent copy of the
database. It holds the secrets of the server: store it encrypted (e.g. with
restic or age) and not on the computers it manages. --out - writes to stdout.`,
	Args: cobra.NoArgs,
	RunE: func(_ *cobra.Command, _ []string) error {
		if backupOut == "" {
			return errors.New("--out is required") //nolint:err113 // CLI usage error.
		}
		var w io.Writer = os.Stdout
		if backupOut != "-" {
			f, err := os.OpenFile(backupOut, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				return err
			}
			defer func() { _ = f.Close() }()
			w = f
		}
		m, err := server.Backup(dataDir, w, time.Now())
		if err != nil {
			if backupOut != "-" {
				_ = os.Remove(backupOut)
			}
			return err
		}
		_, _ = fmt.Fprintf(os.Stderr, "backup of %d files written\n", len(m.Files))
		// For status --max-backup-age and the metrics.
		return withStore(func(s *server.Store) error {
			return s.RecordBackup(time.Now())
		})
	},
}

var backupRunCmd = &cobra.Command{
	Use:   "run --out-dir DIR [--keep N] [--filter CMD --suffix .age] [--pipe CMD]",
	Short: "Write, verify and store a backup; the job of the backup timer",
	Long: `Write a backup of the data directory, verify it as "backup verify" does,
and only then store it:

  --out-dir DIR   as DIR/portmanagster-YYYYMMDD-HHMMSS.tgz (mode 0600)
  --filter CMD    through a shell command, stdin to stdout, e.g. encryption:
                  --filter 'age -r age1...' --suffix .age
  --keep N        keep the newest N files of DIR (with the same suffix)
  --pipe CMD      hand the verified backup to a shell command on stdin, e.g.
                  'restic backup --stdin --stdin-filename "$PORTMANAGSTER_BACKUP_NAME"'

A failed backup, verification, filter or pipe exits non-zero and keeps the
older files. A successful run is recorded for "status --max-backup-age", the
metrics and the dashboard of the admin UI.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		res, err := server.BackupRun(cmd.Context(), dataDir, backupRunOpt)
		if err != nil {
			return err
		}
		if res.File != "" {
			_, _ = fmt.Fprintf(os.Stderr, "backup of %d files verified and written to %s\n", len(res.Manifest.Files), res.File)
		}
		if backupRunOpt.Pipe != "" {
			_, _ = fmt.Fprintf(os.Stderr, "backup of %d files verified and handed to the pipe\n", len(res.Manifest.Files))
		}
		for _, name := range res.Removed {
			_, _ = fmt.Fprintf(os.Stderr, "removed %s (--keep %d)\n", name, backupRunOpt.Keep)
		}
		return withStore(func(s *server.Store) error {
			return s.RecordBackup(time.Now())
		})
	},
}

var backupVerifyCmd = &cobra.Command{
	Use:   "verify FILE",
	Short: "Check a backup: restore it into a temporary directory and load it",
	Args:  cobra.ExactArgs(1),
	RunE: func(_ *cobra.Command, args []string) error {
		f, err := os.Open(args[0])
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		m, err := server.VerifyBackup(f)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(os.Stdout, "backup ok: %d files, created %s\n", len(m.Files), m.Created.Format(time.DateTime+" MST"))
		return nil
	},
}

var restoreCmd = &cobra.Command{
	Use:   "restore FILE",
	Short: "Restore a backup into the data directory, which must not exist or be empty",
	Long: `Restore a backup into the data directory (--dir), which must not exist or
be empty. Stop the server first if it runs on this host. The computers keep
working when the restored server is reachable under the same host name or
address as before (the one in its certificate).`,
	Args: cobra.ExactArgs(1),
	RunE: func(_ *cobra.Command, args []string) error {
		f, err := os.Open(args[0])
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		m, err := server.Restore(f, dataDir)
		if err != nil {
			return err
		}
		detail := "backup of " + m.Created.Format(time.DateTime+" MST")
		err = withStore(func(s *server.Store) error {
			return s.Audit(cliActor, "server.restore", "server", detail, time.Now())
		})
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(os.Stdout, "restored %d files into %s (%s)\n", len(m.Files), dataDir, detail)
		return nil
	},
}

func init() {
	backupCreateCmd.Flags().StringVar(&backupOut, "out", "", "backup file (created with mode 0600; - for stdout)")
	f := backupRunCmd.Flags()
	f.StringVar(&backupRunOpt.OutDir, "out-dir", "", "directory of the backup files (created with mode 0700)")
	f.IntVar(&backupRunOpt.Keep, "keep", 14, "number of backup files kept in --out-dir (0: all)")
	f.StringVar(&backupRunOpt.Filter, "filter", "", "shell command the backup goes through before it is written, e.g. age -r KEY")
	f.StringVar(&backupRunOpt.Suffix, "suffix", "", "suffix of the file names after .tgz, e.g. .age with --filter")
	f.StringVar(&backupRunOpt.Pipe, "pipe", "", "shell command that gets the verified backup on stdin, e.g. restic backup --stdin")
	backupCmd.AddCommand(backupCreateCmd, backupRunCmd, backupVerifyCmd)
	rootCmd.AddCommand(backupCmd, restoreCmd)
}
