package adminui

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/safing/portmaster/mgmt/policy"
	"github.com/safing/portmaster/mgmt/server"
)

const navBackups = "Backups"

type backupsData struct {
	Groups []string
	Group  string
	States []*server.BackupState
	// Due is the number of computers without a recent backup contact.
	Due int
}

func (ui *UI) handleBackups(w http.ResponseWriter, r *http.Request) {
	data := &backupsData{Group: r.URL.Query().Get("group")}
	groups, err := ui.store.Groups()
	if err != nil {
		ui.internalError(w, "backups", err)
		return
	}
	for _, g := range groups {
		if len(g.BackupApps) > 0 {
			data.Groups = append(data.Groups, g.Name)
		}
	}
	data.States, err = ui.store.BackupStates(data.Group, ui.now())
	if err != nil {
		ui.internalError(w, "backups", err)
		return
	}
	for _, st := range data.States {
		if st.Due {
			data.Due++
		}
	}
	ui.render(w, http.StatusOK, "backups", ui.sessionPage(r, navBackups, navBackups, data))
}

// computerBackup returns the backup state of a computer, nil if its group
// has no backup agents.
func (ui *UI) computerBackup(c *server.Computer) (*server.BackupState, error) {
	states, err := ui.store.BackupStates(c.Group, ui.now())
	if err != nil {
		return nil, err
	}
	for _, st := range states {
		if st.Computer == c.ID {
			return st, nil
		}
	}
	return nil, nil //nolint:nilnil // No backup agents is not an error.
}

// splitEntries splits a list of backup agents by lines and commas.
func splitEntries(text string) []string {
	var entries []string
	for _, f := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' }) {
		if f = strings.TrimSpace(f); f != "" {
			entries = append(entries, f)
		}
	}
	return entries
}

func (ui *UI) handleGroupBackupApps(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	entries := splitEntries(r.PostFormValue("apps"))
	err := ui.store.SetGroupBackupApps(name, entries, ui.now())
	switch {
	case errors.Is(err, server.ErrNotFound):
		ui.notFound(w, r, navGroups, "There is no group with this name.")
		return
	case errors.Is(err, policy.ErrBadBackupApp):
		ui.renderGroup(w, r, http.StatusBadRequest, err.Error(), nil)
		return
	case err != nil:
		ui.internalError(w, "set backup agents", err)
		return
	}
	ui.audit(r, "group.backupapps", name, strings.Join(entries, ", "))
	redirect(w, r, groupPath(name), "backup-apps-saved")
}

func (ui *UI) handleGroupBackupAfter(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	d, err := time.ParseDuration(strings.TrimSpace(r.PostFormValue("after")))
	if err != nil || d < 0 {
		ui.renderGroup(w, r, http.StatusBadRequest, "Invalid duration: use e.g. 48h, or 0 to turn the alert off.", nil)
		return
	}
	err = ui.store.SetGroupBackupAfter(name, d)
	if errors.Is(err, server.ErrNotFound) {
		ui.notFound(w, r, navGroups, "There is no group with this name.")
		return
	}
	if err != nil {
		ui.internalError(w, "set backup threshold", err)
		return
	}
	ui.audit(r, "group.backupafter", name, d.String())
	redirect(w, r, groupPath(name), "backup-after-saved")
}
