package netquery

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/safing/portmaster/service/netquery/orm"
	"github.com/safing/portmaster/service/network"
)

// Named arguments of the queries for the management client.
const (
	argSince = ":since"
	argUntil = ":until"
	argLimit = ":limit"
)

// AppContact is the last allowed connection of an app to a target, for the
// backup state of the management client.
type AppContact struct {
	// App is the name of the app profile.
	App    string
	Domain string
	// RemoteIP is the remote address.
	RemoteIP string
	// Last is the start of the last allowed connection.
	Last time.Time
	// Count is the number of allowed connections.
	Count int
}

// AppContacts returns the last allowed connection per target of the apps
// with the given profile names (ignoring case) that started in [since, until), at most
// limit. DNS queries do not count.
func (db *Database) AppContacts(ctx context.Context, apps []string, since, until time.Time, limit int) ([]AppContact, error) {
	if len(apps) == 0 {
		return nil, nil
	}
	args := map[string]any{
		":accept": int(network.VerdictAccept),
		":tunnel": int(network.VerdictRerouteToTunnel),
		":split":  int(network.VerdictRerouteToSplitTun),
		argSince:  since.UTC().Format(orm.SqliteTimeFormat),
		argUntil:  until.UTC().Format(orm.SqliteTimeFormat),
		argLimit:  limit,
	}
	names := make([]string, 0, len(apps))
	for i, app := range apps {
		name := ":app" + strconv.Itoa(i)
		names = append(names, name)
		args[name] = strings.ToLower(app)
	}
	var rows []struct {
		App      string `sqlite:"profile_name"`
		Domain   string `sqlite:"domain"`
		RemoteIP string `sqlite:"remote_ip"`
		Last     int64  `sqlite:"last"`
		Count    int    `sqlite:"count"`
	}
	err := db.Execute(ctx, `SELECT profile_name, domain, remote_ip,
			CAST(strftime('%s', MAX(datetime(started))) AS INTEGER) AS last, COUNT(*) AS count
		FROM main.connections
		WHERE verdict IN (:accept, :tunnel, :split)
		AND lower(profile_name) IN (`+strings.Join(names, ", ")+`)
		AND datetime(started) >= datetime(:since) AND datetime(started) < datetime(:until)
		GROUP BY profile_name, domain, remote_ip ORDER BY last DESC LIMIT :limit`,
		orm.WithNamedArgs(args),
		orm.WithResult(&rows),
	)
	if err != nil {
		return nil, fmt.Errorf("query app contacts: %w", err)
	}
	contacts := make([]AppContact, 0, len(rows))
	for _, r := range rows {
		contacts = append(contacts, AppContact{
			App:      r.App,
			Domain:   r.Domain,
			RemoteIP: r.RemoteIP,
			Last:     time.Unix(r.Last, 0).UTC(),
			Count:    r.Count,
		})
	}
	return contacts, nil
}
