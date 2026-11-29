package main

import (
	"fmt"
	"os"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/safing/portmaster/mgmt/server"
)

var (
	statusCheck        bool
	statusJSON         bool
	statusMaxBackupAge time.Duration
	statusURL          string
)

var statusCmd = &cobra.Command{
	Use:   "status", //nolint:goconst // Command names.
	Short: "Check the server: database, certificates, last backup and (with --url) the client API",
	Long: `Check the server: the data directory and database (quick_check), the CA and
the server certificate (warning 60 days before their end, critical after),
client certificates not renewed before their end, the age of the last
backup (with --max-backup-age) and, with --url, that the client API answers
with a certificate of the CA.

--check prints one line and exits with the code of the Nagios plugin
convention: 0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN (for Icinga, Nagios,
Zabbix, the RMM tools and systemd).`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		checks := server.CheckHealth(cmd.Context(), dataDir, server.HealthOptions{
			MaxBackupAge: statusMaxBackupAge, URL: statusURL,
		})
		code, line := server.HealthResult(checks)
		switch {
		case statusJSON:
			err := printJSON(map[string]any{"result": line, "code": code, "checks": checks})
			if err != nil {
				return err
			}
		case statusCheck:
			_, _ = fmt.Fprintln(os.Stdout, line)
		default:
			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			for _, c := range checks {
				_, _ = fmt.Fprintf(w, "%s\t%s\t%s\n", c.Level, c.Name, c.Message)
			}
			_ = w.Flush()
			_, _ = fmt.Fprintln(os.Stdout, line)
			return nil
		}
		if code != 0 {
			os.Exit(code) //nolint:revive // The exit code is the result of the check.
		}
		return nil
	},
}

func init() {
	statusCmd.Flags().BoolVar(&statusCheck, "check", false, "print one line and exit with 0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN")
	statusCmd.Flags().BoolVar(&statusJSON, "json", false, "print the checks as JSON and exit like --check")
	statusCmd.Flags().DurationVar(&statusMaxBackupAge, "max-backup-age", 0, "warn when the last backup create is older (e.g. 26h); 0 = not checked")
	statusCmd.Flags().StringVar(&statusURL, "url", "", "client API to call, e.g. https://pm.example.lan:8443 (a host name of the server certificate)")
	rootCmd.AddCommand(statusCmd)
}
