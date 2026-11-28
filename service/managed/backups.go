package managed

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/safing/portmaster/base/log"
	"github.com/safing/portmaster/mgmt/policy"
	"github.com/safing/portmaster/service/netquery"
)

// maxContactRows limits the rows read for the backup state.
const maxContactRows = 1000

// contactSource returns the last allowed connection per target of the apps
// that started in [since, until).
type contactSource func(ctx context.Context, apps []string, since, until time.Time, limit int) ([]netquery.AppContact, error)

// backupAppNames returns the distinct app names of the backup agent entries.
func backupAppNames(entries []string) []string {
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		app, _, _ := policy.SplitBackupApp(e)
		if app != "" && !slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(n, app) }) {
			names = append(names, app)
		}
	}
	return names
}

// summarizeBackups returns the last connection of every entry that has
// one, in the order of the entries.
func summarizeBackups(entries []string, contacts []netquery.AppContact) []policy.Backup {
	var backups []policy.Backup
	for _, e := range entries {
		app, target, withTarget := policy.SplitBackupApp(e)
		var b policy.Backup
		for _, c := range contacts {
			if !strings.EqualFold(c.App, app) || withTarget && !policy.MatchBackupTarget(target, c.Domain, c.RemoteIP) {
				continue
			}
			b.Count += c.Count
			if c.Last.After(b.Last) {
				b.Last = c.Last
				b.Target = strings.TrimSuffix(c.Domain, ".")
				if b.Target == "" {
					b.Target = c.RemoteIP
				}
			}
		}
		if b.Count > 0 {
			b.Entry = truncate(e)
			b.Target = truncate(b.Target)
			backups = append(backups, b)
		}
	}
	return backups
}

// backupState returns the backups for a report and whether the query
// worked.
func (m *Managed) backupState(ctx context.Context, entries []string, now time.Time) ([]policy.Backup, bool) {
	if len(entries) == 0 || m.contacts == nil {
		return nil, false
	}
	since := blockWindowStart(m.backupsUntil, now)
	contacts, err := m.contacts(ctx, backupAppNames(entries), since, now, maxContactRows)
	if err != nil {
		log.Warningf("managed: backup state: %s", err)
		return nil, false
	}
	return summarizeBackups(entries, contacts), true
}
