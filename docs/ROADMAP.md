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

- Done: enrollment in the Ansible role, the Salt state and the RMM scripts (server URL, token
  and fingerprints as variables; enrolls only when `manage status` says `enrolled: false`; the
  token goes to the core in `PORTMASTER_ENROLL_TOKEN` and is never logged).
- Done: tokens for more than one computer: `token create --uses N` (also in the admin UI), so
  one playbook run or one RMM script enrolls a room of computers with one token that still
  expires. Every enrollment is audited (`computer.enroll`, actor `token:ID`).
- Done: removing and replacing computers: `computer remove ID` for revoked computers, and
  `computer replace OLD NEW` / "Replace by this computer" for entries with the same host name
  (marked in the list, on the dashboard and in the enroll audit entry).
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

- Done: health and metrics: `portmanagster-server status --check` (database, CA and server
  certificate, client certificates due, age of the last backup, the client API answers; exit
  codes of the Nagios convention) and `serve --metrics-listen` with a Prometheus endpoint
  (computers by state, policy state and silence, open alerts by kind, client API counters,
  database size, certificate ends, last backup). Check commands for Zabbix and Icinga in
  `integrations/rmm/README.md`.
- Done: load test and documented limits: `portmanagster-loadtest` simulates N computers
  (enroll, pull and verify, report with a full block summary) and measures latency, server
  CPU, memory and database growth; CI runs it with 12 computers (`TestRun`). Measured with
  1,000, 5,000 and 11,000 computers, numbers in management-server.md ("Limits and load
  test"): no errors; the client API is not the limit up to about 10,000 computers with full
  block summaries.
- Block summaries at scale (found by the load test): the page "Blocks" and `blocks` sum all
  rows of the selected hours under the database lock, 15 s with 11,000 computers and 2.2
  million rows, while pulls and reports wait. Keep an hourly sum over all computers (or per
  group) next to the per-computer rows, written with each report, and read the page from
  it; run long admin queries on a second, read-only connection so the client API never
  waits for them. Size M. Needs: nothing.
  Test: the load test with 5,000 computers while the page is open: pull p99 stays below
  50 ms; the page answers in under a second.
- Computer list without loading every report: the computer list, the dashboard, the metrics
  and the silent check read every computer with its last report (190 ms with 11,000
  computers, under the database lock). Read only the columns they need, and page the
  computer list in the admin UI. Size S. Needs: nothing.
  Test: the load test with 11,000 computers: a metrics scrape below 50 ms.
- Policy changes in seconds: the design promises a long-poll, the code has only the pull
  every 5 minutes (`PullInterval` in `service/managed/module.go`; `handlePolicy` answers at
  once). Add `GET /v1/policy?wait=...&have=VERSION` that returns when the group changes.
  Why: blocking a domain during an incident should not take 5 minutes. Size M. Needs: the
  load test, since every computer then holds a connection open.
  Test: unit tests with a fake clock; VM test: a `group rules` change is applied within 10
  seconds without `manage pull`.
- Done: scheduled backup: `backup run` writes, verifies and only then stores a backup
  (`--out-dir`, `--keep N`, `--filter` e.g. age, `--pipe` e.g. restic); the packages bring
  `portmanagster-server-backup.timer` (daily, off until enabled, settings in
  `/etc/default/portmanagster-server-backup`). The age of the last good backup is on the
  dashboard, in `status --max-backup-age` and in the metrics. Tested in CI under systemd: a
  broken database fails the unit and keeps the older files.
- Done: warm standby: documented in management-server.md ("Warm standby": copy, daily
  verify, failover, what is lost). `restore` raises the policy sequence by 1,000,000, so the
  computers accept the restored server's policy with the first pull instead of refusing it as
  a rollback; no silent or backup alerts in the first 15 minutes after a start. Tested with
  two servers and one client (`TestWarmStandby`) and with the Linux VM client.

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
