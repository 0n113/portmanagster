package main

import (
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/safing/portmaster/mgmt/server"
)

var computerRemoveCmd = &cobra.Command{
	Use:   "remove ID",
	Short: "Delete a revoked computer with its alerts, block summaries, apps and backup state (the audit log keeps its entries)",
	Args:  cobra.ExactArgs(1),
	RunE: func(_ *cobra.Command, args []string) error {
		return withStore(func(s *server.Store) error {
			c, err := s.RemoveComputer(args[0])
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(os.Stdout, "removed %s (%s)\n", c.ID, c.Hostname)
			return s.Audit(cliActor, "computer.remove", c.ID, c.Hostname, time.Now())
		})
	},
}

var computerReplaceCmd = &cobra.Command{
	Use:   "replace OLD NEW",
	Short: "Revoke the computer OLD because NEW, with the same host name and enrolled later, took its place (e.g. after a reinstall)",
	Args:  cobra.ExactArgs(2),
	RunE: func(_ *cobra.Command, args []string) error {
		return audited("computer.replace", args[0], "by "+args[1], func(s *server.Store) error {
			return s.ReplaceComputer(args[0], args[1])
		})
	},
}

func init() {
	computerCmd.AddCommand(computerRemoveCmd, computerReplaceCmd)
}
