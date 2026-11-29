package adminui

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/safing/portmaster/mgmt/policy"
	"github.com/safing/portmaster/mgmt/server"
)

const (
	fieldApps = "apps"
	appRestic = "restic"
	day       = "24h"
)

func TestBackups(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	secret := h.addTOTPAdmin(testAdmin, server.RoleAdmin)
	ids := h.seed()
	cookie, csrf := h.login(testAdmin, secret)

	mustContain(t, "empty", h.get("/backups", cookie), "No group has backup agents")
	mustContain(t, "group without agents", h.get(officePath, cookie), "the computers report no backup state")

	wantRedirect(t, h.post(officePath+"/backupapps", url.Values{fieldApps: {"restic\r\n ssh@backup.lan , "}}, cookie, csrf),
		officePath, "backup-apps-saved")
	g, _ := h.store.Group("office")
	if len(g.BackupApps) != 2 || g.BackupApps[1] != "ssh@backup.lan" {
		t.Fatalf("agents: %q", g.BackupApps)
	}
	log, _ := h.store.AuditLog(h.now.Add(-time.Second), 1)
	if len(log) != 1 || log[0].Action != "group.backupapps" || log[0].Detail != "restic, ssh@backup.lan" {
		t.Fatalf("audit: %+v", log)
	}
	wantError(t, h.post(officePath+"/backupapps", url.Values{fieldApps: {"ssh@"}}, cookie, csrf), "invalid backup agent")
	if w := h.post("/groups/nope/backupapps", url.Values{fieldApps: {appRestic}}, cookie, csrf); w.Code != http.StatusNotFound {
		t.Fatalf("unknown group: %d", w.Code)
	}

	wantRedirect(t, h.post(officePath+"/backupafter", url.Values{fieldAfter: {day}}, cookie, csrf), officePath, "backup-after-saved")
	wantError(t, h.post(officePath+"/backupafter", url.Values{fieldAfter: {"later"}}, cookie, csrf), "Invalid duration")
	mustContain(t, "group", h.get(officePath, cookie), "<strong>24h</strong> without such a connection")

	// One computer reported a contact; the others are due after 24h.
	last := h.now.Add(-time.Hour)
	err := h.store.SaveReport(ids["healthy"], &policy.Report{Type: policy.TypeReport, Backups: []policy.Backup{
		{Entry: appRestic, Target: "backup.lan", Last: last, Count: 2},
	}}, h.now)
	if err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(25 * time.Hour)
	cookie, _ = h.login(testAdmin, secret)
	body := h.get("/backups", cookie)
	mustContain(t, "backups", body, "without a recent backup contact")
	mustContain(t, "backups", body, "to backup.lan (2 connections)")
	mustContain(t, "computer", h.get("/computers/"+ids["healthy"], cookie), "<h2>Backup</h2>")
	mustContain(t, "filter", h.get("/backups?group=lab", cookie), "or the group has no computers")
}
