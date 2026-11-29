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

var backupOut string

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
	backupCmd.AddCommand(backupCreateCmd, backupVerifyCmd)
	rootCmd.AddCommand(backupCmd, restoreCmd)
}
