package main

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/safing/jess"

	"github.com/safing/portmaster/mgmt/policy"
	"github.com/safing/portmaster/mgmt/server"
)

var (
	rotateKeyFile string
	rotateOut     string
	offKeyFile    string
	offOut        string
	commitForce   bool

	errNotReady = errors.New("not all computers know the next policy key; wait for their next pull or pass --force")
)

var offlineKeyRotateCmd = &cobra.Command{
	Use:   "rotate --key OLD_KEY --out NEW_KEY",
	Short: "Create a new offline key and a statement signed with the old one (run on the admin computer)",
	Long: `Create a new offline key and a key statement, signed with the old key, that
replaces it. Apply the statement on the server with offline-key apply; the
computers follow it and pin the new key. Then sign and publish every group
with the new key: policies signed with the old key are no longer sent.`,
	Args: cobra.NoArgs,
	RunE: func(_ *cobra.Command, _ []string) error {
		old, err := readSecretKey(rotateKeyFile)
		if err != nil {
			return err
		}
		pub, err := createOfflineKey(rotateOut)
		if err != nil {
			return err
		}
		return writeStatement(&policy.KeyStatement{Action: policy.KeyRotate, Key: pub}, old, rotateOut+".rotate.json")
	},
}

var offlineKeyOffCmd = &cobra.Command{
	Use:   "off --key OFFLINE_KEY --out STATEMENT",
	Short: "Create a statement, signed with the offline key, that turns offline signing off (run on the admin computer)",
	Long: `Create a key statement, signed with the offline key, that turns offline
signing off. Apply it on the server with offline-key apply: the computers drop
their pin and the group settings on the server apply directly again.`,
	Args: cobra.NoArgs,
	RunE: func(_ *cobra.Command, _ []string) error {
		if offOut == "" {
			return errors.New("--out is required") //nolint:err113 // CLI usage error.
		}
		key, err := readSecretKey(offKeyFile)
		if err != nil {
			return err
		}
		return writeStatement(&policy.KeyStatement{Action: policy.KeyOff}, key, offOut)
	},
}

var offlineKeyApplyCmd = &cobra.Command{
	Use:   "apply STATEMENT",
	Short: "Apply a key statement of offline-key rotate or off (run on the server)",
	Args:  cobra.ExactArgs(1),
	RunE: func(_ *cobra.Command, args []string) error {
		data, err := os.ReadFile(args[0])
		if err != nil {
			return err
		}
		st, err := policy.ParseKeyStatement(data)
		if err != nil {
			return err
		}
		var newFP string
		err = withStore(func(s *server.Store) error {
			_, newFP, err = server.ApplyKeyStatement(dataDir, data)
			if err != nil {
				return err
			}
			return s.Audit(cliActor, "offlinekey."+st.Action, "server", newFP, time.Now())
		})
		if err != nil {
			return err
		}
		if st.Action == policy.KeyOff {
			_, _ = fmt.Fprintln(os.Stdout, "offline signing off: the computers drop their pin with the next pull and apply the group settings of the server.")
			return nil
		}
		_, _ = fmt.Fprintf(os.Stdout, "offline key rotated to %s\n", newFP)
		_, _ = fmt.Fprintln(os.Stdout, "Sign and publish every group with the new key; until then its computers keep their last policy.")
		return nil
	},
}

var policyKeyCmd = &cobra.Command{
	Use:   "policy-key",
	Short: "Rotate the policy signing key of the server",
	Long: `Rotate the policy signing key of the server without enrolling the computers
again:

  1. policy-key rotate   creates the next key; the policies name it
  2. policy-key status   shows which computers know it (after their next pull)
  3. policy-key commit   signs with the next key from then on

Computers that did not learn the next key refuse the policies after the
commit and must enroll again. The server picks up the change without a
restart; enroll commands printed before the commit no longer work.`,
}

var policyKeyRotateCmd = &cobra.Command{
	Use:   "rotate",
	Short: "Create the next policy key",
	Args:  cobra.NoArgs,
	RunE: func(_ *cobra.Command, _ []string) error {
		var fp string
		err := withStore(func(s *server.Store) error {
			var err error
			fp, err = server.RotatePolicyKey(dataDir)
			if err != nil {
				return err
			}
			return s.Audit(cliActor, "policykey.rotate", "server", fp, time.Now())
		})
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(os.Stdout, "next policy key: %s\nThe computers learn it with their next pull; check with policy-key status, then policy-key commit.\n", fp)
		return nil
	},
}

var policyKeyStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show which computers know the next policy key",
	Args:  cobra.NoArgs,
	RunE: func(_ *cobra.Command, _ []string) error {
		return withStore(func(s *server.Store) error {
			next, rows, err := server.RotationStatus(s, dataDir)
			if err != nil {
				return err
			}
			ready := 0
			for _, r := range rows {
				state := "waiting"
				if r.Ready {
					state = "ready"
					ready++
				}
				_, _ = fmt.Fprintf(os.Stdout, "%-32s  %-20s  %-12s  %s\n", r.Computer.ID, r.Computer.Hostname, r.Computer.Group, state)
			}
			_, _ = fmt.Fprintf(os.Stdout, "next policy key %s: %d of %d computers ready\n", next, ready, len(rows))
			return nil
		})
	},
}

var policyKeyCommitCmd = &cobra.Command{
	Use:   "commit",
	Short: "Sign with the next policy key from now on",
	Args:  cobra.NoArgs,
	RunE: func(_ *cobra.Command, _ []string) error {
		return withStore(func(s *server.Store) error {
			next, rows, err := server.RotationStatus(s, dataDir)
			if err != nil {
				return err
			}
			waiting := 0
			for _, r := range rows {
				if !r.Ready {
					waiting++
				}
			}
			if waiting > 0 && !commitForce {
				return fmt.Errorf("%w (%d waiting)", errNotReady, waiting)
			}
			err = server.CommitPolicyKey(dataDir)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(os.Stdout, "policy key %s in use; the previous one is in %s\n", next, server.FilePolicyOldKey)
			if waiting > 0 {
				_, _ = fmt.Fprintf(os.Stdout, "%d computers did not know the key and must enroll again.\n", waiting)
			}
			return s.Audit(cliActor, "policykey.commit", "server", fmt.Sprintf("%s, %d computers not ready", next, waiting), time.Now())
		})
	},
}

var policyKeyAbortCmd = &cobra.Command{
	Use:   "abort",
	Short: "Drop the next policy key",
	Args:  cobra.NoArgs,
	RunE: func(_ *cobra.Command, _ []string) error {
		return audited("policykey.abort", "server", "", func(*server.Store) error {
			return server.AbortPolicyKeyRotation(dataDir)
		})
	},
}

// writeStatement signs a key statement and writes it to a new file.
func writeStatement(st *policy.KeyStatement, key *jess.Signet, out string) error {
	if _, err := os.Stat(out); err == nil { //nolint:noinlineerr // Existence check.
		return fmt.Errorf("%s: %w", out, errFileExists)
	}
	data, err := policy.SignKeyStatement(st, key, time.Now())
	if err != nil {
		return err
	}
	err = os.WriteFile(out, data, 0o644) //nolint:gosec // Signed, no secret.
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(os.Stdout, "key statement (%s): %s; apply it on the server with offline-key apply\n", st.Action, out)
	return nil
}

func init() {
	offlineKeyRotateCmd.Flags().StringVar(&rotateKeyFile, "key", "", "current secret offline key file")
	offlineKeyRotateCmd.Flags().StringVar(&rotateOut, "out", "", "file for the new secret key; the public key goes to FILE.pub, the statement to FILE.rotate.json")
	offlineKeyOffCmd.Flags().StringVar(&offKeyFile, "key", "", "current secret offline key file")
	offlineKeyOffCmd.Flags().StringVar(&offOut, "out", "", "file for the statement")
	policyKeyCommitCmd.Flags().BoolVar(&commitForce, "force", false, "commit although some computers do not know the next key")
	offlineKeyCmd.AddCommand(offlineKeyRotateCmd, offlineKeyOffCmd, offlineKeyApplyCmd)
	policyKeyCmd.AddCommand(policyKeyRotateCmd, policyKeyStatusCmd, policyKeyCommitCmd, policyKeyAbortCmd)
	rootCmd.AddCommand(policyKeyCmd)
}
