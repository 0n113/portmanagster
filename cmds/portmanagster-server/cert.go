package main

import (
	"fmt"
	"log/slog"
	"os"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/safing/portmaster/mgmt/policy"
	"github.com/safing/portmaster/mgmt/server"
)

var (
	clientValidity time.Duration
	renewHosts     []string
)

var certCmd = &cobra.Command{
	Use:   "cert",
	Short: "Certificates of the server and the computers",
}

var certStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show the validity of the CA, the server certificate and the client certificates",
	Args:  cobra.NoArgs,
	RunE: func(_ *cobra.Command, _ []string) error {
		ca, srv, err := server.ServerCerts(dataDir)
		if err != nil {
			return err
		}
		now := time.Now()
		_, _ = fmt.Fprintf(os.Stdout, "CA:                  valid until %s (%s)\n", day(ca.NotAfter), left(ca.NotAfter, now))
		_, _ = fmt.Fprintf(os.Stdout, "server certificate:  valid until %s (%s), hosts %v\n", day(srv.NotAfter), left(srv.NotAfter, now), server.CertHosts(srv))
		_, _ = fmt.Fprintf(os.Stdout, "                     %s\n", policy.Fingerprint(srv.Raw))
		return withStore(func(s *server.Store) error {
			computers, err := s.Computers()
			if err != nil {
				return err
			}
			for _, c := range computers {
				if c.Revoked || c.CertExpires.IsZero() || c.CertExpires.Sub(now) > server.CertAlert {
					continue
				}
				_, _ = fmt.Fprintf(os.Stdout, "client %s (%s): certificate valid until %s, not renewed\n", c.ID, c.Hostname, day(c.CertExpires))
			}
			return nil
		})
	},
}

var certRenewServerCmd = &cobra.Command{
	Use:   "renew-server",
	Short: "Issue a new server certificate from the CA (the running server uses it without a restart)",
	Long: `Issue a new server certificate from the CA. Enrolled computers check the
server against the CA and the host name, so they accept it; keep the host
names and addresses the computers use (the ones of the current certificate
unless --host is given). Enroll commands printed before carry the old
fingerprint and no longer work. The previous certificate stays in
server.old.crt.`,
	Args: cobra.NoArgs,
	RunE: func(_ *cobra.Command, _ []string) error {
		_, current, err := server.ServerCerts(dataDir)
		if err != nil {
			return err
		}
		cert, err := server.RenewServerCert(dataDir, renewHosts, time.Now())
		if err != nil {
			return err
		}
		for _, h := range server.CertHosts(current) {
			if !slices.Contains(server.CertHosts(cert), h) {
				_, _ = fmt.Fprintf(os.Stderr, "Warning: %s is no longer in the certificate; computers that reach the server by it fail.\n", h)
			}
		}
		fp := policy.Fingerprint(cert.Raw)
		err = withStore(func(s *server.Store) error {
			return s.Audit(cliActor, "cert.renew-server", "server", fp, time.Now())
		})
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(os.Stdout, "server certificate valid until %s, hosts %v\nfingerprint: %s\n",
			day(cert.NotAfter), server.CertHosts(cert), fp)
		return nil
	},
}

// warnCertExpiry logs a warning when the server certificate or the CA
// expires soon.
func warnCertExpiry(dir string, logger *slog.Logger) {
	ca, srv, err := server.ServerCerts(dir)
	if err != nil {
		logger.Error("read certificates", "err", err)
		return
	}
	now := time.Now()
	if srv.NotAfter.Sub(now) < server.ServerCertWarn {
		logger.Warn("the server certificate expires soon; renew it with cert renew-server", "expires", srv.NotAfter)
	}
	if ca.NotAfter.Sub(now) < server.ServerCertWarn {
		logger.Warn("the CA expires soon; the computers must enroll with a new server then", "expires", ca.NotAfter)
	}
}

func day(t time.Time) string {
	return t.UTC().Format(time.DateOnly)
}

func left(t, now time.Time) string {
	d := t.Sub(now)
	if d < 0 {
		return "expired"
	}
	return fmt.Sprintf("%d days left", int(d.Hours()/24))
}

func init() {
	certRenewServerCmd.Flags().StringSliceVar(&renewHosts, "host", nil, "DNS name or IP address (repeatable; default: the ones of the current certificate)")
	certCmd.AddCommand(certStatusCmd, certRenewServerCmd)
	rootCmd.AddCommand(certCmd)
}
