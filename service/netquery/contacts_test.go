package netquery

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/safing/portmaster/service/network"
)

func TestAppContacts(t *testing.T) { //nolint:paralleltest // uses the package-level module.
	db := newTestDatabase(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	const (
		appRestic = "restic"
		backupLan = "backup.lan."
		ipBackup  = "192.0.2.10"
		evil      = "evil.example."
	)
	conns := []Conn{
		{ID: "a", ProfileName: appRestic, Domain: backupLan, RemoteIP: ipBackup, ActiveVerdict: network.VerdictAccept, Started: now.Add(-3 * time.Minute)},
		{ID: "b", ProfileName: appRestic, Domain: backupLan, RemoteIP: ipBackup, ActiveVerdict: network.VerdictAccept, Started: now.Add(-time.Minute)},
		// The DNS query and a blocked connection do not count.
		{ID: "c", ProfileName: appRestic, Domain: backupLan, ActiveVerdict: network.VerdictRerouteToNameserver, Started: now},
		{ID: "d", ProfileName: appRestic, Domain: evil, RemoteIP: "192.0.2.66", ActiveVerdict: network.VerdictBlock, Started: now},
		// Another app and a connection before the window.
		{ID: "e", ProfileName: appFirefox, Domain: backupLan, RemoteIP: ipBackup, ActiveVerdict: network.VerdictAccept, Started: now},
		{ID: "f", ProfileName: appRestic, Domain: "old.lan.", RemoteIP: "192.0.2.11", ActiveVerdict: network.VerdictAccept, Started: now.Add(-time.Hour)},
	}
	for _, c := range conns {
		require.NoError(t, db.Save(ctx, c, false))
	}

	contacts, err := db.AppContacts(ctx, []string{"Restic", "borg"}, now.Add(-5*time.Minute), now.Add(time.Second), 100)
	require.NoError(t, err)
	assert.Equal(t, []AppContact{
		{App: appRestic, Domain: backupLan, RemoteIP: ipBackup, Last: now.Add(-time.Minute), Count: 2},
	}, contacts)

	none, err := db.AppContacts(ctx, nil, now.Add(-5*time.Minute), now, 100)
	require.NoError(t, err)
	assert.Empty(t, none)
}
