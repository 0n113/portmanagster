package main

import (
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/safing/portmaster/mgmt/server"
)

var (
	backupAppsClear bool
	backupsGroup    string
)

var groupBackupAppsCmd = &cobra.Command{
	Use:   "backup-apps NAME [APP|APP@TARGET...]",
	Short: "Set the backup agents whose last connection the computers of a group report",
	Long: `Set the backup agents whose last connection the computers of a group report,
e.g. "restic" or "ssh@backup.example.lan" (the app name as shown in the
Portmaster, optionally with the domain or IP of the backup server; Borg connects
through ssh). The computers send the time, the number of connections and the
domain or IP of the last allowed connection of each agent; the server shows it
and raises the backup alert (see group backup-after). Part of the policy.
--clear removes the agents.`,
	Args: cobra.MinimumNArgs(1),
	RunE: func(_ *cobra.Command, args []string) error {
		entries := args[1:]
		if len(entries) == 0 && !backupAppsClear {
			return errNoEntries
		}
		if backupAppsClear {
			entries = nil
		}
		return audited("group.backupapps", args[0], strings.Join(entries, ", "), func(s *server.Store) error {
			return s.SetGroupBackupApps(args[0], entries, time.Now())
		})
	},
}

var groupBackupAfterCmd = &cobra.Command{
	Use:   "backup-after NAME DURATION",
	Short: "Set after how long without a backup contact a computer of the group raises an alert (0 turns it off)",
	Args:  cobra.ExactArgs(2),
	RunE: func(_ *cobra.Command, args []string) error {
		d, err := time.ParseDuration(args[1])
		if err != nil || d < 0 {
			return fmt.Errorf("%w: %q", errBadDuration, args[1])
		}
		return audited("group.backupafter", args[0], d.String(), func(s *server.Store) error {
			return s.SetGroupBackupAfter(args[0], d)
		})
	},
}

var backupsCmd = &cobra.Command{
	Use:   "backups",
	Short: "Show the last backup contact of the computers of groups with backup agents",
	Args:  cobra.NoArgs,
	RunE: func(_ *cobra.Command, _ []string) error {
		return withStore(func(s *server.Store) error {
			states, err := s.BackupStates(backupsGroup, time.Now())
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(w, "ID\tHOSTNAME\tGROUP\tSTATE\tAGENT\tLAST (UTC)\tTARGET\tCONNECTIONS")
			for _, st := range states {
				state := "ok"
				if st.Due {
					state = "due"
				}
				for _, c := range st.Contacts {
					last := "never"
					if !c.Last.IsZero() {
						last = c.Last.Format(time.DateTime)
					}
					_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\n", st.Computer, st.Hostname, st.Group, state,
						c.Entry, last, c.Target, c.Count)
				}
			}
			return w.Flush()
		})
	},
}

func init() {
	groupBackupAppsCmd.Flags().BoolVar(&backupAppsClear, "clear", false, "remove the backup agents")
	backupsCmd.Flags().StringVar(&backupsGroup, "group", "", "only computers of this group")
	groupCmd.AddCommand(groupBackupAppsCmd, groupBackupAfterCmd)
	rootCmd.AddCommand(backupsCmd)
}
