# Roadmap

portmanagster builds central management on top of portmasterpro (Portmaster without SPN,
accounts and telemetry). The approach: integrate with tools that already do a job well instead
of rebuilding them, and add our own server only where the Portmaster needs one.

## Step 0: scriptable settings and profiles (done)

`portmaster-core settings|profile export|import`, see
[central-management.md](central-management.md). Any remote administration tool that can run a
command as root can manage the Portmaster with it.

## Step 1: integration with remote administration tools

- Done: Ansible role in `integrations/ansible/` (install, settings, profiles, health check,
  settings backup).
- Done: `portmaster-core status` and `status --check` with monitoring exit codes.
- Done: Salt state and scripts for Tactical RMM, MeshCentral, Zabbix, Icinga/Nagios and Wazuh
  (`integrations/salt/`, `integrations/rmm/`).
- Done: `portmaster-core connections`, a read-only export of the connection history as JSON
  lines, with a cursor for periodic export.
- Done: Ansible collection `portmanagster.portmaster` (`integrations/ansible/`), built in CI;
  published to Galaxy on a tag `ansible-vX.Y.Z` once the secret `GALAXY_API_KEY` is set.

## Step 2: network-wide monitoring of malware connections

The Portmaster sees which app on which computer connects where, and which connections the filter
lists (malware, phishing, trackers) block. Sent to a central place, this shows infected
computers early.

- Done: export of connection events as JSON lines to a file (systemd timer), with computer, app,
  destination, verdict, reason and the matching filter lists (`integrations/siem/`).
- Done: Wazuh agent config and rules, tested with wazuh-logtest
  (`integrations/siem/wazuh/test/test-rules.sh`); snippets for Fluent Bit, Loki, Filebeat and
  Graylog.
- Done with the management server: the alerts to syslog (RFC 5424 over UDP, TCP or TLS,
  `serve --alert-syslog`).
- Done: syslog output of the connection events of the computers
  (`portmaster-core connections --syslog`, RFC 5424 over UDP, TCP or TLS, with a systemd timer).
- Done: a Grafana dashboard for the connection events in Loki (`integrations/siem/grafana/`).
- Done: a Wazuh dashboard for the alerts of the Portmaster rules (`integrations/siem/wazuh/dashboards/`).
- Done with the management server (step 4, phase C5): alerts for blocked connections to malware
  domains and new apps with network access, with a webhook.
- Done with the management server: the `denials` alert for many blocked connections of one app
  on one computer within an hour (threshold per group).

## Step 3: backups

Backups are not the job of a firewall; existing tools do it better (restic, Borg, UrBackup).
portmanagster will support them where the firewall is involved:

- Done: `portmaster-core backup create|restore`: the global settings and all local app
  profiles in one directory; restore validates everything first.
- Done: the Ansible role and the RMM backup scripts use it.
- Done: profiles that let only the backup agent (restic, Borg, UrBackup) reach the backup
  server (`integrations/backup-agents/`), and `portmaster_app_rules` in the Ansible role to set
  them per computer.
- Done: the backup state of each computer in the central view of the management server: the
  last connection of the backup agents per computer, with an alert when there was none for a
  time (`group backup-apps`, `group backup-after`, page "Backups").

## Step 4: own management server and agent

Needed when push via other tools is not enough: central view, policies that local admins cannot
change, offline computers that apply the policy when they come back.

Design and phases: [management-server.md](management-server.md). Phase A: server with
enrollment, signed policies, drift correction and status reports; B: locked policy layer in the
core; C: web UI and alerts (done); D: offline signing, key rotation, certificate renewal, backup, packages
and container image (done).

- Pull model: each Portmaster asks the server for its policy; no open port on the clients.
- Enrollment with a one-time token, then mutual TLS with a per-computer certificate.
- Policies signed with Ed25519; clients apply only signed policies of their server.
- A locked central settings layer: settings set by the policy cannot be changed in the local UI.
- Admin view: computers, versions, state, recent blocks; groups with their own policies.
- Self-hosted, no cloud, no telemetry.
- Done: policy files for computers without a connection to the server (`computer
  export-policy` on the server, `portmaster-core manage import FILE` on the computer).

## Step 5: rollout and life cycle of managed computers

Step 4 ends at one computer and one hand-typed `manage enroll`. A network of 20 to 200 computers
needs enrollment through the tools of step 1, and a way to retire computers again.

- Enrollment in the Ansible role, the Salt state and the RMM scripts: variables for the server
  URL, the token and both fingerprints; the task runs `portmaster-core manage enroll` only when
  `manage status` says `enrolled: false`, and never logs the token. Today none of
  `integrations/ansible`, `integrations/salt` and `integrations/rmm` knows `manage`.
  Why: enrolling by hand does not scale past a few computers. Size S. Needs: nothing.
  Test: Linux VM test with the role against a local `portmanagster-server` (as the step
  "Management" of `tools/vmtest/linux/smoke.sh` does); `portmaster-enroll.ps1` in the Windows
  smoke test; a second run changes nothing.
- Tokens for more than one computer: `token create --uses N` (the `tokens` table has only
  `used`), so one playbook run or one RMM script enrolls a room of computers with one token
  that still expires. Audited per enrollment. Size S. Needs: nothing.
  Test: unit tests of `Store.Enroll`; use N+1 is refused.
- Removing and replacing computers: `computer remove ID` (today there is only `revoke`, and a
  revoked computer stays in every list for ever), and a notice on enrollment when the host name
  is already known, with "replace" in the UI: the old entry is revoked and its alerts closed.
  Why: reinstalled and scrapped computers otherwise pile up as `silent` alerts. Size M.
  Test: unit tests in `mgmt/server`; UI test in `mgmt/adminui`; VM test: enroll, reinstall the
  state directory, enroll again, one computer in `computer list`.
- Offline enrollment (follow-up to the policy files for air-gapped networks): the client
  writes a request file (CSR and host data), `portmanagster-server computer enroll-file` signs
  it and writes a bundle with the certificate, the pinned keys and the first signed policy,
  `portmaster-core manage import` takes the bundle. Size M. Builds on `computer export-policy` and `manage import`.
  Test: unit tests in `service/managed`; Linux VM test without a network path to the server.
- Report files for offline computers: `portmaster-core manage report -o FILE` writes the
  report the client would send (`policy.Report`), signed with the client key;
  `portmanagster-server report import FILE...` stores it like a pulled one, so the central
  view and the alerts also cover the air-gapped computers. Size M. Needs: offline enrollment.
  Test: unit tests (wrong signature, old report, unknown computer are refused); VM test.

## Step 6: versions and updates of the Portmaster

Automatic updates are off in this fork, because Safing's binaries would replace the build
(`core/automaticUpdates`, see the README). The server knows the version of every computer
(`computers.core_version`) but does nothing with it. Distribution stays with the package
manager, Ansible and the RMM tools; the server says who is behind.

- Minimum version per group: `group min-version NAME X.Y.Z`, a new alert `outdated`, a
  version column with a filter on the page "Computers" and a count per version on the
  dashboard. Why: after a security fix the admin must see which computers still run the old
  build. Size S. Needs: nothing.
  Test: unit tests in `mgmt/server/alerts_test.go`; the alert resolves when the report
  carries the new version.
- Signed server and client packages and a package repository: sign the .deb and .rpm (today
  "the packages are not signed", rpm 6 needs `--nosignature`), and publish an apt and a dnf
  repository from the release workflow, so `apt upgrade` and `dnf upgrade` roll out new
  versions. Why: this is the update channel that replaces the disabled updater on Linux.
  Size M. Needs: a signing key as a CI secret; where to host the repository is open.
  Test: container test: add the repository in Debian and Fedora containers, install, upgrade
  from the previous version, signature check on.
- Pinned version in the integrations: `portmaster_version` in the Ansible role and the Salt
  state, and an RMM script for Windows that installs a given installer silently and checks
  `portmaster-core status` afterwards. Size S to M. Needs: the repository for Linux.
  Test: VM tests on Linux and Windows: upgrade from the previous release, settings, profiles
  and the enrollment survive, the policy is in force after the restart.
- Open, decide before building: an own update index for the built-in updater
  (`service/updates`, `BinariesIndexURLs` in `service/config.go`, signed with jess like
  Safing's), served by the management server or a web server. It would give Windows a
  rollout by group, but needs an own signing key in `service/configure/updates.go`, and it is
  the "software distribution" that management-server.md lists as a non-goal. Size L.

## Step 7: running the server

The server has backup, restore, packages and an image. What is missing is what an admin needs
to trust it over years: monitoring, limits that are known, and a plan for a dead host.

- Health and metrics: `portmanagster-server status --check` with the exit codes of
  `portmaster-core status --check` (database opens, certificates not near their end, last
  backup, the server answers), and `serve --metrics-listen` with a Prometheus endpoint
  (computers by state, open alerts by kind, reports per minute, database size, days until
  the certificates expire). Neither exists today. Size S. Needs: nothing.
  Test: unit tests; the CI job of `server-image.yml` scrapes the endpoint; check scripts for
  Zabbix and Icinga next to those in `integrations/rmm/`.
- Load test and documented limits: a tool that simulates N enrolled clients (enroll, pull,
  report with a full block summary) against one server, run in CI with a small N and by hand
  with 1,000 and 5,000. Publish the numbers (CPU, memory, database growth per day) in
  management-server.md. Why: nobody knows the limit today; there is no benchmark, and
  `Store.Computers()` and the page "Computers" load every computer with its last report on
  each request, without paging. Size M. Needs: nothing.
  Test: the tool is the test; fix what it finds (paging, indexes) in follow-up PRs.
- Policy changes in seconds: the design promises a long-poll, the code has only the pull
  every 5 minutes (`PullInterval` in `service/managed/module.go`; `handlePolicy` answers at
  once). Add `GET /v1/policy?wait=...&have=VERSION` that returns when the group changes.
  Why: blocking a domain during an incident should not take 5 minutes. Size M. Needs: the
  load test, since every computer then holds a connection open.
  Test: unit tests with a fake clock; VM test: a `group rules` change is applied within 10
  seconds without `manage pull`.
- Scheduled backup in the packages: a timer `portmanagster-server-backup.timer` that runs
  `backup create` and `backup verify`, keeps N files and can pipe to a command (age, restic);
  the age of the last good backup on the dashboard and in the metrics. Size S.
  Test: package test in a systemd container; a broken backup fails the unit.
- Warm standby, documented and tested: restore the nightly backup on a second host, switch
  the DNS name. High availability stays a non-goal; clients keep their last policy while
  the server is down. The page says what is lost (enrollments and policy changes since the
  backup) and how the policy sequence recovers. Size S. Needs: scheduled backup.
  Test: container test with two servers and one client, as in the restore test of D4.

## Step 8: automation, audit and compliance

Everything goes through the web UI or a root shell on the server. Scripts, ticket systems
and auditors need other doors, and a second pair of eyes is the cheap protection against a
bad policy on every firewall at once.

- Policy history: keep each published group policy (settings, locks, rules, profiles, who,
  when), show the difference to the previous one on the group page, `group history NAME` and
  `group revert NAME VERSION` (published as a new, higher version). Today only the current
  row of `groups` exists. Why: "what changed on Tuesday" and a fast way back. Size M.
  Test: unit tests in `mgmt/server`; UI test; VM test: revert reaches the client.
- Machine-readable output and audit export: `--json` for `computer list`, `alerts`, `blocks`,
  `backups` and `audit` (today aligned text only), `audit --since --format jsonl|csv`, and the
  audit log to syslog with the code of `serve --alert-syslog` (`mgmt/syslog`). Why: evidence
  for ISO 27001 and similar reviews, and input for scripts. Size S.
  Test: unit tests; the Wazuh container test gets rules for the audit events.
- Read-only API with tokens: `GET /api/v1/computers|groups|alerts|blocks|audit` on the admin
  listener, with tokens created by `portmanagster-server api-token create --role viewer`
  (stored hashed, expiry, audited, rate limited like the login). The admin UI has no JSON API
  besides the login. Why: inventory, ticket systems, own dashboards. Size M. Needs: `--json`
  output (the same structs).
  Test: unit tests in `mgmt/adminui`; a token cannot reach a write route.
- Write API for the same token model with the role admin: groups, tokens, move and revoke.
  Size M. Needs: read-only API. Not with offline signing: publishing still needs the signed
  file. Test: unit tests; every call is in the audit log with the token name.
- Approval by a second admin: per server or per group, a change of settings, rules or
  profiles is a draft until another admin account approves it. The draft and publish states
  of offline signing (`DraftDiffers`, `group publish`) already model this; approval is the
  variant without an offline key. Size M to L. Needs: policy history (the approver sees the
  difference).
  Test: unit tests; UI test: the author cannot approve, a viewer cannot approve; VM test: a
  draft does not reach the client.

## Step 9: finer policies

- A computer in more than one group: the design says "a computer is in one or more groups;
  policies of later groups override earlier ones per key", the database has one `grp` column.
  Either build it (base group plus role groups such as "servers" or "laptops") or correct
  the design. Why: without it, every combination needs its own copy of the settings.
  Size L (policy build, offline signing per group, alerts and thresholds per group, UI).
  Test: unit tests in `mgmt/policy`; VM test with two groups and an override.
- Smaller alternative, decide first: a group inherits from one parent group (`group create
  --parent`). Covers "everything as in office, plus" with far less change. Size M.
- macOS: not planned. The fork has no macOS code (no build target, no packet interception);
  a client would be a port of the Portmaster itself, not a management feature. Listed so the
  question has an answer.
