package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"

	"github.com/spf13/cobra"

	corebase "github.com/safing/portmaster/service/core/base"
)

// The manage commands enroll this computer at a portmanagster server. The
// running Portmaster does the enrollment itself; these commands only call
// its local API.

var (
	manageServer   string
	manageToken    string
	manageServerFP string
	manageKeyFP    string
	manageOffFP    string
)

// envEnrollToken is the environment variable that may hold the enrollment
// token instead of --token.
const envEnrollToken = "PORTMASTER_ENROLL_TOKEN" //nolint:gosec // The name of a variable, not a credential.

var errNoToken = errors.New("give the enrollment token with --token or in " + envEnrollToken)

var manageCmd = &cobra.Command{
	Use:   "manage",
	Short: "Enroll this computer at a portmanagster management server",
}

var manageEnrollCmd = &cobra.Command{
	Use:           "enroll",
	Short:         "Enroll with a one-time token; pin the server certificate and the policy key",
	Args:          cobra.NoArgs,
	SilenceUsage:  true,
	SilenceErrors: true, // main prints the error.
	RunE: func(cmd *cobra.Command, _ []string) error {
		token := manageToken
		if token == "" {
			// From the environment, so that it is not in the process list
			// (Ansible, Salt and the RMM scripts pass it this way).
			token = os.Getenv(envEnrollToken)
		}
		if token == "" {
			return errNoToken
		}
		body, err := json.Marshal(map[string]string{
			"server":       manageServer,
			"token":        token,
			"serverFp":     manageServerFP,
			"policyKeyFp":  manageKeyFP,
			"offlineKeyFp": manageOffFP,
		})
		if err != nil {
			return err
		}
		return printAPIResult(syncRequest(cmd.Context(), http.MethodPost, "managed/enroll", url.Values{}, mimeJSON, body))
	},
}

var manageStatusCmd = &cobra.Command{
	Use:           "status",
	Short:         "Show whether this computer is managed and the state of its policy",
	Args:          cobra.NoArgs,
	SilenceUsage:  true,
	SilenceErrors: true, // main prints the error.
	RunE: func(cmd *cobra.Command, _ []string) error {
		return printAPIResult(syncRequest(cmd.Context(), http.MethodGet, "managed/status", url.Values{}, mimeJSON, nil))
	},
}

var managePullCmd = &cobra.Command{
	Use:           "pull",
	Short:         "Pull and apply the policy now and send a report",
	Args:          cobra.NoArgs,
	SilenceUsage:  true,
	SilenceErrors: true, // main prints the error.
	RunE: func(cmd *cobra.Command, _ []string) error {
		return printAPIResult(syncRequest(cmd.Context(), http.MethodPost, "managed/pull", url.Values{}, mimeJSON, []byte("{}")))
	},
}

var manageImportCmd = &cobra.Command{
	Use:           "import FILE",
	Short:         "Apply a signed policy from a file (exported on the server with computer export-policy), for computers without a connection to the server",
	Args:          cobra.ExactArgs(1),
	SilenceUsage:  true,
	SilenceErrors: true, // main prints the error.
	RunE: func(cmd *cobra.Command, args []string) error {
		data, err := os.ReadFile(args[0])
		if err != nil {
			return err
		}
		return printAPIResult(syncRequest(cmd.Context(), http.MethodPost, "managed/import", url.Values{}, mimeJSON, data))
	},
}

var manageLeaveCmd = &cobra.Command{
	Use:           "leave",
	Short:         "Remove the enrollment; the applied settings stay",
	Args:          cobra.NoArgs,
	SilenceUsage:  true,
	SilenceErrors: true, // main prints the error.
	RunE: func(cmd *cobra.Command, _ []string) error {
		return printAPIResult(syncRequest(cmd.Context(), http.MethodPost, "managed/leave", url.Values{}, mimeJSON, []byte("{}")))
	},
}

func init() {
	manageCmd.PersistentFlags().StringVar(&syncAPIAddress, "api", corebase.DefaultAPIListenAddress, "address of the Portmaster API")
	manageEnrollCmd.Flags().StringVar(&manageServer, "server", "", "server URL, e.g. https://pm.example.lan:8443")
	manageEnrollCmd.Flags().StringVar(&manageToken, "token", "", "enrollment token (or in the environment variable "+envEnrollToken+")")
	manageEnrollCmd.Flags().StringVar(&manageServerFP, "server-fp", "", "fingerprint of the server certificate (sha256:...)")
	manageEnrollCmd.Flags().StringVar(&manageKeyFP, "policy-key-fp", "", "fingerprint of the policy key (sha256:...)")
	manageEnrollCmd.Flags().StringVar(&manageOffFP, "offline-key-fp", "", "optional: fingerprint of the offline key (sha256:...); then only offline-signed policies are applied")
	for _, f := range []string{"server", "server-fp", "policy-key-fp"} {
		_ = manageEnrollCmd.MarkFlagRequired(f)
	}
	manageCmd.AddCommand(manageEnrollCmd, manageStatusCmd, managePullCmd, manageImportCmd, manageLeaveCmd)
	rootCmd.AddCommand(manageCmd)
}

func printAPIResult(data []byte, err error) error {
	if err != nil {
		return err
	}
	var out bytes.Buffer
	if json.Indent(&out, bytes.TrimSpace(data), "", "  ") != nil {
		out.Reset()
		out.Write(bytes.TrimSpace(data))
	}
	out.WriteByte('\n')
	_, err = os.Stdout.Write(out.Bytes())
	return err
}
