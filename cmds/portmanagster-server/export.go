package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/safing/portmaster/mgmt/policy"
	"github.com/safing/portmaster/mgmt/server"
)

var (
	exportPolicyGroup string
	exportPolicyOut   string

	errExportWhich = errors.New("give computer IDs or --group")
)

var computerExportPolicyCmd = &cobra.Command{
	Use:   "export-policy [ID...] --out DIR",
	Short: "Write the signed policy of computers to files, for computers without a connection to the server (portmaster-core manage import)",
	Args:  cobra.ArbitraryArgs,
	RunE: func(_ *cobra.Command, args []string) error {
		if (len(args) == 0) == (exportPolicyGroup == "") {
			return errExportWhich
		}
		srv, err := server.Load(dataDir, nil)
		if err != nil {
			return err
		}
		defer func() { _ = srv.Store.Close() }()
		ids := args
		if exportPolicyGroup != "" {
			ids, err = groupComputers(srv.Store, exportPolicyGroup)
			if err != nil {
				return err
			}
		}
		err = os.MkdirAll(exportPolicyOut, 0o700)
		if err != nil {
			return err
		}
		now := time.Now()
		for _, id := range ids {
			c, signed, err := srv.ExportPolicy(id, now)
			if err != nil {
				return err
			}
			path := filepath.Join(exportPolicyOut, c.ID+".policy.json")
			err = os.WriteFile(path, signed, 0o600)
			if err != nil {
				return err
			}
			version, err := policyVersion(signed)
			if err != nil {
				return err
			}
			err = srv.Store.Audit(cliActor, "computer.export-policy", c.ID, fmt.Sprintf("version %d", version), now)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(os.Stdout, "%s  %s  policy %d  %s\n", c.ID, c.Hostname, version, path)
		}
		return nil
	},
}

// groupComputers returns the IDs of the active computers of a group.
func groupComputers(s *server.Store, group string) ([]string, error) {
	_, err := s.Group(group)
	if err != nil {
		return nil, err
	}
	list, err := s.Computers()
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, c := range list {
		if c.Group == group && !c.Revoked {
			ids = append(ids, c.ID)
		}
	}
	return ids, nil
}

// policyVersion reads the version of a signed policy, for the output.
func policyVersion(signed []byte) (uint64, error) {
	var p policy.Policy
	err := json.Unmarshal(signed, &p)
	if err != nil {
		return 0, err
	}
	return p.Version, nil
}

func init() {
	computerExportPolicyCmd.Flags().StringVar(&exportPolicyGroup, "group", "", "export all active computers of this group")
	computerExportPolicyCmd.Flags().StringVar(&exportPolicyOut, "out", "", "directory for the files ID.policy.json (required)")
	_ = computerExportPolicyCmd.MarkFlagRequired("out")
	computerCmd.AddCommand(computerExportPolicyCmd)
}
