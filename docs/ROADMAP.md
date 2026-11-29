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
