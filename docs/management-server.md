# Design: management server and agent (roadmap step 4)

Status: phase A done: the server side of enrollment and policies (A1, see
[Server commands](#server-commands)) and the client module in portmaster-core (A2, see
[Client commands](#client-commands)), profiles per group and reports (A3), and the VM tests
on Linux and Windows (A4, step "Management" of the smoke tests). Phase B done (policy layer,
see [Phase B plan](#phase-b-plan)). Phase C done (see [Phase C plan](#phase-c-plan)): the admin web UI
with accounts, login, audit log, all pages and the write actions of the command line (see
[Admin web UI](#admin-web-ui)), the opt-in summaries of blocked connections (see
[Block summaries](#block-summaries)), and alerts with a webhook (see
[Alerts and webhook](#alerts-and-webhook)). Phase D done (see
[Phase D plan](#phase-d-plan)): D1, offline signing of the group policies (see
[Offline signing](#offline-signing)), D2, rotating the offline key and the policy key and
turning offline signing off (see [Key rotation](#key-rotation)), D3, renewing the
certificates and catching clocks that are off (see [Certificates](#certificates)), and D4,
backup, restore, packages and upgrades (see [Operations](#operations)).
This document fixes the architecture and the order of work; details of each phase are settled
in its PR.

## Why

Steps 0-3 manage the Portmaster by push through existing tools (Ansible, Salt, RMM). That leaves
four gaps:

1. **No central view**: which computers run which version, are they healthy, what do they block.
2. **No enforcement**: a local admin can change every setting again; the next push may or may
   not come.
3. **Offline computers**: a laptop that is away during the push stays on the old config.
4. **No fleet-wide events**: the connection export goes to a SIEM only if one exists.

The management server closes these gaps. It does not replace the integrations: small setups
keep using Ansible; the server is for setups that need the four points above.

## Goals and non-goals

Goals:
- Self-hosted, one binary, no cloud, no telemetry, no account at a vendor.
- Clients pull; no open port on any client.
- A compromised network or a stolen server TLS key must not be enough to change a client's
  firewall: clients apply only policies signed with the policy key they pinned at enrollment.
- Works with the Linux and Windows Portmaster of this fork, same code.
- Usable from the first phase: central view and enforcement before a web UI exists.

Non-goals (for now):
- Multi-tenant hosting, high availability, a cloud service.
- Remote shell or software distribution: RMM tools do that.
- Collecting full connection history centrally by default (privacy; opt-in per group).

## Architecture

```
            admins (CLI on the server host, later web UI)
                         |
              +----------v-----------+        policy signing key
              |  portmanagster-server |<----- (on the server, or offline in phase D)
              |  SQLite, CA, API      |
              +----------^-----------+
                         | HTTPS, mutual TLS, client pulls every few minutes
          +--------------+---------------+
          |              |               |
   portmaster-core  portmaster-core  portmaster-core
   + managed module + managed module + managed module
```

### Server: `cmds/portmanagster-server`

- Go, in this repository, one static binary; packaged as rpm/deb and as a container image
  (see [Operations](#operations)).
- Storage: SQLite (`zombiezen.com/go/sqlite`, already used by netquery), one file, backup with
  existing tools (step 3).
- Internal CA for client certificates, created at `init`. The server's own TLS certificate is
  separate (internal CA or ACME/own PKI); clients pin it at enrollment.
- Admin interface in phase A: a CLI on the server host that talks to the server over a Unix
  socket (root only). No admin port on the network until the web UI phase, which adds admin
  accounts with passkeys/TOTP (see [Phase C plan](#phase-c-plan)).

### Client: module `service/managed` in portmaster-core

- No separate agent process: the core already runs as root/SYSTEM, has the settings, profiles,
  status and netquery in-process. Off unless enrolled.
- State in the data dir: client key and certificate, pinned server certificate and policy key,
  last applied policy (signed, as received), so the policy applies at boot without network.
- Pull loop: every 5 minutes (server-tunable, with jitter) and a long-poll so a policy change
  arrives in seconds while online. Backoff on errors; the last good policy stays in force.
- Reports with each pull: version, `core/status` (the same data as `status`), applied policy
  version, overridden policy defaults and refused settings. Optional per group: summary of
  blocked connections (counts per app/list/domain), or the connection export lines.

### Enrollment

1. Admin creates a token for a group, for one computer or with `--uses N` for up to N
   (e.g. one token for a playbook run or an RMM script over a room of computers):
   `portmanagster-server token create --group office --valid 24h [--uses 30]`.
   The output contains the server URL, the token and the fingerprints of the server TLS
   certificate and of the policy key.
2. On the client (as root, e.g. through Ansible or the RMM tool once):
   `portmaster-core manage enroll --server https://pm.example.lan:8443 --token ... --server-fp sha256:... --policy-key-fp sha256:...`
   (or the token in `PORTMASTER_ENROLL_TOKEN` instead of `--token`). The Ansible role
   (`portmaster_manage_*`), the Salt state `portmaster.manage` and the RMM script
   `portmaster-enroll` do this and skip computers that are enrolled already.
3. The client creates its key pair locally (the private key never leaves it), sends a CSR with
   the token; the server checks the token (uses left, not expired), issues a client
   certificate (1 year, renewed automatically at half life) and records the computer.
4. From then on every request uses mutual TLS. Revoking a computer = server rejects its
   certificate (checked against the database, no CRL distribution needed).

`portmaster-core manage status` shows the state; `manage leave` unenrolls (local root can
always do this, as root can always uninstall; the server sees the computer go silent).

### Policy

A policy is a JSON document per computer, built by the server from the computer's groups:

```json
{
  "type": "policy",
  "version": 42,
  "issued": "2026-12-01T10:00:00Z",
  "computer": "<computer ID, the CN of its client certificate>",
  "settings": { "filter/lists": ["TRAC", "MAL", "BAD"], "filter/blockInbound": true },
  "locked": ["filter/lists", "filter/blockInbound"],
  "rules": { "endpoints": ["- MAL"], "serviceEndpoints": [] },
  "profiles": [ { "type": "profile", "source": "local", "name": "restic", "...": "..." } ]
}
```

- Signed with the policy key using jess `filesig` JSON signatures (Ed25519), the same mechanism
  as the update indexes, so no new crypto code.
- The client checks: signature against the pinned key, `computer` is itself, `version` higher
  than the applied one (no rollback/replay). Then it applies and stores it.
- `settings` and `profiles` use the formats of the existing settings and profile exports, so the
  import code (`service/sync`) does the validation and the application.
- `rules` are policy-level endpoint rules evaluated before all profile and global rules (e.g.
  organisation-wide blocks); see phase B.
- Groups: a computer is in one or more groups; policies of later groups override earlier ones
  per key. Settings not in the policy stay local.

### Enforcement: the policy layer (phase B)

Phase A enforced by **drift correction**: the client set the policy settings again when they
differed and reported the drift. A local admin could still change a setting until the next
pull, and an app profile could override a global setting. Since phase B (B3) the client sets a
**policy layer** that the config system and the profiles respect: locked settings cannot be
changed at all, unlocked ones are defaults a local admin may override (reported, not
reverted). See [Phase B plan](#phase-b-plan) for the details.

## Server commands

```bash
# Once: CA, server certificate for the given names/IPs, policy signing key, database.
portmanagster-server --dir /var/lib/portmanagster init --host pm.example.lan --host 192.168.1.10
portmanagster-server fingerprints

# Groups and their settings (a settings export from `portmaster-core settings export`).
portmanagster-server group create office
portmanagster-server group set office office-settings.yaml --lock filter/lists
portmanagster-server group list
portmanagster-server group delete office    # only without computers; deletes its unused tokens
portmanagster-server group block-summary office on   # opt-in, see "Block summaries"
portmanagster-server group silent-after office 2h    # silent alert after 2h without contact (default 24h, 0 = off)
portmanagster-server group backup-apps office restic ssh@backup.example.lan   # see "Backup state"; --clear removes them
portmanagster-server group backup-after office 48h   # backup alert after 48h without a backup contact (default, 0 = off)
portmanagster-server backups [--group office]

# App profiles of a group (profile exports from `portmaster-core profile export`), e.g. the
# backup agent rules from integrations/backup-agents; replaces the previous ones.
portmanagster-server group profiles office restic.yaml sshd.yaml
portmanagster-server group profiles office --clear

# Endpoint rules of a group, evaluated before all app profile and global rules. The file is
# YAML or JSON: {endpoints: ["- *.ads.example"], serviceEndpoints: ["- *"]}; every rule
# starts with "+ " or "- ".
portmanagster-server group rules office office-rules.yaml
portmanagster-server group rules office --clear

# Enrollment token (one use, or --uses N for up to N computers, at most 1000); prints the
# enroll command for the client. Each enrollment is in the audit log (actor token:ID).
portmanagster-server token create --group office --valid 24h --url https://pm.example.lan:8443
portmanagster-server token create --group office --valid 4h --uses 30 --url https://pm.example.lan:8443
portmanagster-server token list
portmanagster-server token revoke <id>      # the ID from token list (start of the hash); ends the uses left

# Client API on :8443 (mutual TLS); computers and revocation.
portmanagster-server serve --listen :8443
portmanagster-server computer list          # with policy version and health of the last report
portmanagster-server computer show <id>     # last report as JSON
portmanagster-server computer move <id> lab # gets the policy of the new group with its next pull
portmanagster-server computer revoke <id>
portmanagster-server computer replace <old> <new>   # same host name, <new> enrolled later: revokes <old>
portmanagster-server computer remove <id>   # a revoked computer, with its alerts, blocks, apps and backup state
portmanagster-server computer export-policy --group office --out DIR   # policy files for computers without a connection
portmanagster-server blocks [--group office] [--computer <id>] [--app NAME] [--list MAL] [--target DOMAIN] [--since 24h]

# Alerts (see "Alerts and webhook").
portmanagster-server serve --alert-webhook https://hooks.example.lan/portmanagster/<secret> [--alert-webhook-level warning]
portmanagster-server alerts [--state open|new|acknowledged|resolved|all] [--level warning] [--kind malware] [--group office]
portmanagster-server alert ack 12 13        # audited
portmanagster-server alert test-webhook https://hooks.example.lan/portmanagster/<secret>
portmanagster-server serve --alert-syslog tls://siem.example.lan:6514 [--alert-syslog-ca siem-ca.pem] [--alert-syslog-level warning]
portmanagster-server alert test-syslog udp://siem.example.lan
portmanagster-server group denial-alert office 300   # blocked connections of one app per hour (default 500, 0 = off)

# Offline signing (see "Offline signing"): create the key on the admin computer, set the
# public key on the server, then export, sign (admin computer) and publish per group.
portmanagster-server offline-key create --out offline.key      # admin computer; writes offline.key.pub
portmanagster-server offline-key set offline.key.pub           # server
portmanagster-server offline-key show
portmanagster-server group export office --out office.json      # server
portmanagster-server sign --key offline.key office.json         # admin computer; shows the content, asks
portmanagster-server group publish office office.signed.json    # server; audited
portmanagster-server offline-key rotate --key offline.key --out offline2.key   # admin computer
portmanagster-server offline-key off --key offline.key --out off.json          # admin computer
portmanagster-server offline-key apply offline2.key.rotate.json                # server; audited

# Rotation of the policy key of the server (see "Key rotation"); no restart needed.
portmanagster-server policy-key rotate
portmanagster-server policy-key status      # which computers know the next key
portmanagster-server policy-key commit [--force]
portmanagster-server policy-key abort

# Certificates (see "Certificates").
portmanagster-server cert status            # CA, server certificate, client certificates not renewed
portmanagster-server cert renew-server [--host pm.example.lan --host 192.0.2.10]
portmanagster-server serve --client-cert-validity 8760h

# Health check and metrics (see "Monitoring").
portmanagster-server status [--check] [--json] [--max-backup-age 26h] [--url https://127.0.0.1:8443]
portmanagster-server serve --listen :8443 --metrics-listen 127.0.0.1:9464

# Backup and restore of the data directory (see "Operations").
portmanagster-server backup create --out pm-backup.tgz      # also while the server runs
portmanagster-server backup verify pm-backup.tgz
portmanagster-server backup run --out-dir /var/backups/portmanagster --keep 14   # create, verify, keep N; the job of the timer
portmanagster-server --dir /var/lib/portmanagster restore pm-backup.tgz   # empty or missing directory; audited

# Accounts of the admin web UI and the audit log (see "Admin web UI").
portmanagster-server admin add alice [--role admin|viewer] [--url https://pm.example.lan:8444]
portmanagster-server admin list
portmanagster-server admin reset alice      # removes passkeys, TOTP and sessions, prints a new setup link
portmanagster-server admin remove alice
portmanagster-server audit [--since 24h] [--limit 100]
```

The data directory is root-only (0700): `ca.key`, `server.key` and `policy.key` are the
secrets; `portmanagster.db` holds groups, token hashes and computers. Back it up with
`backup create` (see [Operations](#operations)). The admin commands open the database directly, so they run on the server
host only. Every change through them is recorded in the audit log with the actor `cli`. Policy versions come from one sequence that
increases with every change of a group or an enrollment.

After every pull the client sends a report (`POST /v1/report`): the applied policy version,
the core version, the policy defaults a local admin overrode (`overridden`), the policy
settings that are not in force (`refused`: invalid value or unknown to this core version, or
invalid rules), the last error and the `core/status` data. The server keeps the last report
per computer. `computer list` shows the applied version (`current` when it is the newest) and a
health summary (`ok`, or e.g. `no interception, 2 problems, 1 overridden`); overrides, refused
settings and client errors are also logged by `serve`.

### Admin web UI

`serve` also runs the admin web UI (phase C), by default on `127.0.0.1:8444`, so it is reached
through an SSH tunnel (`ssh -L 8444:localhost:8444 pm.example.lan`, then open
http://localhost:8444). Flags:

- `--admin-listen ADDR`: listen address; empty turns the UI off.
- `--admin-url URL`: the address admins open (default `http://localhost:8444`). Passkeys are
  bound to its host name, so changing the host later needs new passkeys (`admin reset`).
- `--admin-cert FILE --admin-key FILE`: TLS for the UI when it listens on the network; the
  session cookie is then `Secure`. Plain HTTP is meant for localhost only.
- `--client-url URL`: the client API address the UI puts into the enroll command of a new
  token (prefilled, can be changed per token).

Accounts are created on the server host: `admin add NAME` prints a one-time setup link (15
minutes). Opening it sets up a passkey (recommended) or an authenticator app (TOTP, RFC 6238,
the key is shown as text and as `otpauth://` link). There are no passwords. A lost passkey or
phone: `admin reset NAME` prints a new link. Roles: `admin` may change everything, `viewer`
only looks; the server refuses every POST of a viewer except the logout.

Security: sessions are random tokens of which only the hash is stored, valid 12 hours after the
login and ended after 30 minutes without use; cookie `HttpOnly`, `SameSite=Strict`. Every POST
needs the same origin (`Origin`, or `Sec-Fetch-Site: same-origin`) and, with a session, its CSRF
token. 5 failed logins within 15 minutes block the account name and the IP address for the
rest of the window. A TOTP code works once. Pages are rendered on the server without inline
scripts or styles under a strict content security policy. Logins, logouts and account changes
are in the audit log (`admin:NAME`).

Pages (C2, for both roles):

- **Dashboard:** active, silent and revoked computers, computers on the current policy, groups,
  valid tokens; the computers that need attention with the reason; the latest changes.
- **Computers:** list with group and state filter (all, needs attention, revoked); detail page
  with the last report: applied policy version, policy error, policy defaults changed locally,
  refused settings, Portmaster status with its problems and the full status as reported.
- **Groups:** list with counts; detail page with the settings (locked or default), the
  endpoint rules, the app profiles and the computers of the group.
- **Tokens:** enrollment tokens with group, creation, expiry and state; only the start of the
  token hash is shown.
- **Audit log:** newest first, with search and size.

A computer is **silent** after 30 minutes without contact (since its enrollment if it never
pulled). Its policy is **current** when its last report came after the last change of its
group, **pending** before, **error** when the last pull or apply failed. It **needs attention**
when it is silent, has a policy error, has no report yet, waits more than 30 minutes for a
policy change, or its report shows the Portmaster not ready, interception off, problems or
refused settings. Policy defaults a local admin overrode are shown, but are no reason for
attention.

Write actions (C3, role admin), with the same validation as the command line (shared in
`mgmt/server`), each recorded in the audit log as `admin:NAME`:

| Command line | UI |
| --- | --- |
| `group create` | Groups: "New group" |
| `group set` (`--lock`, `--lock-all`) | Group: "Edit settings", settings export as text, locked keys one per line or "Lock all" |
| `group profiles` (`--clear`) | Group: "Add a profile" (file or pasted; same name replaces), "Remove profile" per profile |
| `group rules` (`--clear`) | Group: "Edit rules", one rule per line, `#` comments; empty clears |
| `group delete` | Group: "Delete group" (only without computers) |
| `token create` | Tokens: "New token" (with uses); shows the token and the enroll command with both fingerprints once |
| `token revoke` | Tokens: "Revoke" on a token with uses left |
| `computer move` | Computer: "Move to group" |
| `computer revoke` | Computer: "Revoke computer" |
| `computer replace` | Computer: "Same host name" with "Replace by this computer" on the newer entry |
| `computer remove` | Computer: "Remove computer" on a revoked computer |

Removing, revoking and deleting ask for confirmation. Accounts (`admin`), `init`,
`fingerprints` and `audit` stay on the command line.

## Client commands

```bash
# Enroll with the command printed by `token create`; both fingerprints are pinned.
portmaster-core manage enroll --server https://pm.example.lan:8443 --token <token> \
  --server-fp sha256:... --policy-key-fp sha256:...
portmaster-core manage status
portmaster-core manage pull    # pull and apply now, send a report
portmaster-core manage import FILE   # apply a policy file (computers without a connection)
portmaster-core manage leave   # the policy values stay as user settings
```

Before it sends the token, the client fetches the policy key (`GET /v1/policy-key`) and checks
it against the pin, so a wrong pin does not use up the token. With offline signing on the
server, the enroll command also has `--offline-key-fp sha256:...`, checked the same way.

The client keeps its state in `<data dir>/managed/` (0700, files 0600): `state.json`,
`client.key`, `client.crt`, `ca.crt` and the last verified `policy.json`. When the core is
created, before interception starts, it sets the policy layer (settings and rules) from the
stored policy, so there is no unmanaged window at boot and an offline computer stays
configured; at start it imports the profiles of the stored policy, then pulls every 5 minutes.
A policy is applied only if its signature matches the pinned policy key, it names this
computer and its version is not lower than the applied one; otherwise the previous policy
stays in force (at boot: none, so the user values apply).

### Reinstalled and scrapped computers

A reinstalled computer enrolls again and gets a new entry; the old one stays and turns
`silent`. Entries with the same host name are marked: `computer list` shows `active, host
name twice`, the dashboard lists them as needing attention, the enrollment in the audit log
names the other entries, and the computer page of the newer one offers "Replace by this
computer". Replacing (`computer replace OLD NEW`) revokes the older entry (refused when NEW was
enrolled before OLD, so swapped arguments cannot revoke the computer in use); its open
alerts are resolved by the next check. `computer remove ID` deletes a revoked computer with
its alerts, block summaries, apps and backup state, e.g. a scrapped one; the audit log keeps
its entries. Only revoked computers can be removed, so a certificate in use never loses its
record by mistake.

### Computers without a connection to the server

For air-gapped networks the policy also travels as a file. The computer is enrolled once
while it can reach the server (e.g. before it goes into the closed network, or through a
temporary connection); after that, the server writes its policy into a file and the file is
carried over (USB stick, data diode):

```bash
# On the server: one file ID.policy.json per computer (audited as computer.export-policy).
portmanagster-server computer export-policy --group office --out /media/usb/policies
portmanagster-server computer export-policy 4d9a82ff... --out /media/usb/policies
# On the computer, as root:
portmaster-core manage import /media/usb/policies/4d9a82ff....policy.json
```

The file is the signed policy a pull returns, so it is checked the same way: the signature of
the pinned policy key (or the offline key with offline signing), this computer, and a version
not lower than the applied one; an older or changed file and the file of another computer are
refused. A file can be imported again. `manage status` shows `lastImport`. The pulls every 5
minutes keep failing on such a computer (`lastError`); that does not touch the applied policy.
The computer sends no reports, so the server shows it with the state of its last report and,
after `group silent-after`, raises the `silent` alert for it; set it to a long time or `0` for such groups.
Key rotations need a policy file signed while the rotation runs, as with pulls.

The policy values are a layer above the user settings: `settings export` shows the user
values, `settings export --effective` the values in force. Locked settings cannot be changed
(`managed by policy`); a local admin may override an unlocked one, which is listed as
`overridden` in the status and in the report. `manage leave` removes the layer and keeps the
configuration: locked values and defaults without a user value become user values, and the
policy rules are put before the global rules.

The app shows the policy: locked settings are read-only and marked "Managed by your
organisation" (also in the app settings), policy defaults are marked "Default set by your
organisation" and "Reset" returns to the policy value. The global settings start with a panel
showing the server, group, policy version, last update, changed defaults and settings not
applied, and a notice when the organisation receives a summary of the blocked connections.

### Block summaries

Off by default; an admin turns it on per group (`group block-summary NAME on`, or the group page
of the UI, both audited). The policy then carries `blockSummary`, and every report of the
computers of the group adds a summary of the connections blocked since the last report: per
app (profile name), reason (the setting that blocked, e.g. `filter/lists` or
`filter/endpoints`), filter lists (the source lists and their categories, e.g. `AA-AD,ADS,TRAC`,
so that `--list MAL` finds every malware list), domain (or IP without a domain) and direction, the number of
connections. At most 200 entries, the largest first; text fields are cut at 255 bytes. No
allowed connections, no addresses besides the target, no ports, paths or user names. The
client reads the live connection database (netquery), which keeps ended connections for 10
minutes, so a summary covers at most the last 10 minutes; a report that does not reach the
server is not repeated.

The server keeps the summaries only of groups with the opt-in (and drops them otherwise),
summed per computer and hour, for `serve --block-retention` (default 720h, pruned every hour),
and summed per group and hour over all computers for the page "Blocks" (written every 30
seconds, so the page lags at most that long).
Reports are limited to 512 KiB and 200 entries. The UI shows the largest blocks of the last 24
hours on the computer and group pages and all of them on the page "Blocks", filtered by group,
computer, app, list, domain or IP and period; `portmanagster-server blocks` shows the same on
the command line. The Portmaster app on the computers shows that the summary is sent.

With the summary the client also sends the apps that had allowed connections in the same time
(at most 200): the profile name and the first 32 hex characters of the SHA-256 of the
executable path, no path. The server keeps them per computer for the new app alert; they are
not part of the stored report.

### Backup state

Backups are made by restic, Borg, UrBackup and the like; the Portmaster sees when their agent
connects to its server. A group lists its backup agents (`group backup-apps`, or the group
page): the app name as the Portmaster shows it (case does not matter), optionally with `@` and the domain or IP of
the backup server, e.g. `restic`, `UrBackup Client` or `ssh@backup.example.lan` (Borg
connects through ssh, so without the target every ssh connection would count). The list is
part of the policy; with offline signing it applies after the next signed publish.

With every report the computers send, per agent, the last allowed connection since the
previous report (DNS queries do not count): the time, the domain or IP and the number of
connections, nothing else. `manage status` on the computer shows `backupApps`. The server keeps
the latest per computer and agent; `backups` and the page "Backups" show them, the computer
page its own. A computer whose agents had no connection for `group backup-after` (default 48h;
counted from the enrollment if there never was one) raises the `backup` alert.

A connection proves that the agent reached its server, not that the backup is complete or can
be restored; check that with the backup tool itself. The firewall rules for the agents are in
[integrations/backup-agents](../integrations/backup-agents/README.md).

### Alerts and webhook

The server raises alerts from the reports, the block summaries and a check of the last contact
every 5 minutes:

| Kind | Level | Raised when | Ends |
|---|---|---|---|
| `silent` | warning | no contact for the threshold of the group (`group silent-after`, default 24h, 0 = off) | resolved at the next contact |
| `interception` | critical | the report says the network interception is off | resolved when it is on again |
| `problems` | warning, info for module warnings only | the core is not ready or reports module errors or warnings (e.g. while the filter lists are downloaded after the start) | resolved when they are gone |
| `refused` | warning | the client refused policy settings | resolved when none are refused |
| `error` | warning | the client could not pull or apply the policy | resolved after a good pull |
| `overridden` | info | a local admin changed a policy default | resolved when the defaults are back |
| `clock` | warning | the time in the report differs from the server by more than 10 minutes | resolved when it is back in line |
| `certificate` | warning | the client certificate ends within 30 days (a sixth of a shorter validity) and was not renewed | resolved after a renewal |
| `malware` | critical | a block summary entry has the list category `MAL`; one alert per app and target, counting the blocked connections | acknowledged by an admin |
| `denials` | warning | the blocked connections of one app on one computer in the current hour pass the threshold of the group (`group denial-alert`, default 500, 0 = off; needs the block summary); at most one per app and hour, with the number of targets and the most blocked one | acknowledged by an admin |
| `backup` | warning | none of the backup agents of the group had a connection for `group backup-after` (default 48h, 0 = off), see "Backup state" | resolved after a connection |
| `new-app` | info | an app not seen before on the computer had allowed connections (needs the block summary; no alerts in the first 24 hours after the first app list, which only holds the apps that happened to be used) | acknowledged by an admin |

Alerts are `new`, `acknowledged` or `resolved`. A condition alert keeps one open alert per
computer and kind and updates its message and time; acknowledging it hides it from the "new"
count but it stays open until the condition ends. A malware hit after the alert was
acknowledged raises a new one. Acknowledging is audited (`alert.ack`). Resolved alerts and
acknowledged malware and new app alerts are deleted after `serve --alert-retention` (default
2160h, 90 days). Revoked computers get their condition alerts resolved.

The dashboard shows the number of new and critical alerts and the latest open ones; the page
"Alerts" lists them with filters (state, level and above, kind, group, computer) and buttons to
acknowledge; the computer and group pages show their open alerts; the group page sets the
silent, the denials and the backup threshold. `portmanagster-server alerts` and `alert ack` do the same on the command
line.

With `serve --alert-webhook URL` the server posts every raised and resolved alert as JSON,
from `--alert-webhook-level` up (info, warning or critical; default info):

```json
{
  "event": "raised",
  "text": "[critical] pc-17 (office): Firefox: connection to evil.example blocked by a malware list (MAL,UHB)",
  "alert": {"id": 12, "computer": "<id>", "hostname": "pc-17", "group": "office", "kind": "malware",
            "subject": "Firefox evil.example", "level": "critical", "message": "…",
            "first": "2026-11-28T10:00:00Z", "last": "2026-11-28T10:05:00Z", "count": 3, "state": "new"},
  "time": "2026-11-28T10:05:00Z"
}
```

`event` is `raised` or `resolved`; `text` is a one-line summary for chat tools (Matrix, Slack
and Mattermost incoming webhooks show the `text` field). A delivery that fails (no 2xx answer
within 10 seconds) is tried again after 5 seconds, 30 seconds and 2 minutes, then logged and
dropped. There is no header option: put a secret into the URL path or query if the receiver
needs one; the server logs only the host of the URL. `alert test-webhook URL` sends a test
alert.

With `serve --alert-syslog URL` the server also sends every raised and resolved alert to a
syslog server, from `--alert-syslog-level` up, as an RFC 5424 message whose text is the JSON
of the webhook:

```
<132>1 2026-11-28T10:05:00Z pm portmanagster-server 812 raised - {"event":"raised","text":"[warning] pc-17 (office): Curl: 612 connections blocked within an hour …","alert":{…},"time":"…"}
```

- `udp://HOST[:514]`, `tcp://HOST[:601]` or `tls://HOST[:6514]`; TCP and TLS use octet
  counting (RFC 6587, RFC 5425), which rsyslog (`imtcp`, `imptcp`), syslog-ng
  (`syslog()` source), Graylog and Wazuh accept. TLS checks the server certificate against
  the system roots or `--alert-syslog-ca FILE` and the host name of the URL.
- The facility is `daemon`, or `?facility=` with `user`, `auth` or `local0` to `local7`. The
  severity is crit (2) for critical, warning (4), info (6) and notice (5) for resolved alerts;
  the MSGID is `raised` or `resolved`.
- A broken connection is dialed again; failed sends are retried like the webhook, then logged
  and dropped. UDP gives no feedback: use TCP or TLS where alerts must not get lost.

`alert test-syslog URL [--ca FILE]` sends a test alert. Webhook and syslog can be used
together.

### Offline signing

The policy key lives on the server, so whoever takes over the server can sign any policy and
change every firewall. With offline signing, the group policies are signed with a second key
that never touches the server; the server only distributes them.

1. On an admin computer (not the server): `offline-key create --out offline.key` writes the
   secret key (0600) and `offline.key.pub` and prints the fingerprint. Keep the secret key
   offline and backed up; without it no policy can be changed any more (key rotation is
   phase D2).
2. On the server: `offline-key set offline.key.pub` (refuses a secret key and a second,
   different key). From now on the server sends computers only signed group policies; the
   settings, rules and profiles of a group are a draft.
3. For every group: `group export NAME` (or "Download the draft for signing" on the group
   page), copy the file to the admin computer, `sign --key offline.key NAME.json` (shows the
   settings, locks, rules, profiles and block summary state and asks before it signs; `--yes`
   for scripts), copy `NAME.signed.json` back and `group publish NAME NAME.signed.json` (or
   upload it on the group page). Every publish is audited (`group.publish`).

The signed group policy holds the group name, the content and its version, the signing time
in Unix seconds. The server refuses a file signed with another key, for another group or not
newer than the published one, and still wraps it in its own signature for each computer (so
the computer binding and the version sequence stay as before). The client:

- pins the offline key at enrollment (`--offline-key-fp`, printed by `token create` and the UI)
  or, for computers enrolled before, on the first signed policy it gets (trust on first use,
  logged);
- applies only the content of the signed group policy; whatever else the server puts into its
  policy is ignored;
- refuses, once the key is pinned, an unsigned policy, a policy signed with another key or for
  another group than the one the server names, and an older version of a group policy than
  the one applied (per group, so moving a computer between groups works). The previous policy
  stays in force and the report carries the error, which raises the `error` alert.

A group without a signed policy gets none: the server answers 503 and its computers keep their
last policy. The group page shows the key, the published version, whether the draft differs
from it and the forms for download and upload (admins only); the Managed status of the client
(`manage status`) shows the pinned key. What stays with the server: it picks which signed
group policy a computer gets (a computer can be moved to another group with its own signed
policy), it can withhold policies, and it sees the reports. Turning offline signing off again
needs a statement signed with the offline key (see [Key rotation](#key-rotation)).

### Key rotation

**Offline key.** A computer never gives up its pinned offline key, except for a key statement
signed with it:

1. On the admin computer: `offline-key rotate --key offline.key --out offline2.key` writes the
   new key, `offline2.key.pub` and `offline2.key.rotate.json`, the statement signed with the
   old key.
2. On the server: `offline-key apply offline2.key.rotate.json` (audited). The server keeps all
   statements in `offline.chain` and sends them with every policy; a computer follows the
   statements signed with its pinned key and pins the new key, also when it was offline for
   several rotations.
3. Sign and publish every group with the new key. Published policies signed with the old key
   are no longer sent (the group page says so); until the new one is published, the computers
   keep their last policy. To keep that gap short, export and sign all groups with the new key
   before step 2 and publish them right after it.

`offline-key off --key offline.key --out off.json` and `offline-key apply off.json` turn
offline signing off the same way: the computers drop their pin and the group settings of the
server apply directly again. A key that signed a statement or was rotated to cannot be set
again (its old statements could be replayed); create a new one. Rotation is for a planned
change of the key: whoever has the old key can also sign a rotation to a key of their own, so
a stolen offline key needs new enrollments.

**Policy key.** The server signs every policy with its policy key, which the computers pin at
enrollment. `policy-key rotate` creates the next key (`policy.next.key`); from then on every
policy names it, signed with the current key, and the computers accept policies signed with
either key. `policy-key status` lists which computers reported the next key (after their next
pull); `policy-key commit` refuses while computers are missing, unless `--force`. After the
commit the server signs with the new key (the old one stays in `policy.old.key`); computers
pin it with their first policy signed by it. A computer that did not learn the next key
refuses the policies from then on and must enroll again. The running server picks up rotate,
commit and abort without a restart; enroll commands printed before the commit carry the old
fingerprint and no longer work. `manage status` on the client shows `policyKeyFp` and
`nextPolicyKeyFp`.

### Certificates

The CA of the server is valid for 10 years, the server certificate for 2 years, the client
certificates for 1 year (`serve --client-cert-validity`). `cert status` shows them; `serve`
logs a warning when the server certificate or the CA expires within 60 days.

**Client certificates** are renewed by the clients: after a pull, when a third of the
validity is left, the client sends a request for a new key (`POST /v1/renew`) with its
current certificate. The server keeps the previous certificate valid until the computer uses
the new one, so a renewal whose answer is lost does no harm; an interrupted write of the new
key and certificate is completed before the next request. `manage status` shows
`certExpires`. A certificate within 30 days (a sixth of a shorter validity) of its end that was not renewed (e.g. an old
Portmaster or a computer that was offline for months) raises the `certificate` alert; an
expired one ends the management of the computer, which must enroll again.

**The server certificate** is renewed with `cert renew-server`: enrolled computers check the
server against the CA and the host name, not against the fingerprint, so they accept the new
certificate without anything else. Keep the host names and addresses the computers use (the
command keeps the ones of the current certificate unless `--host` is given, and warns about
dropped ones). The running server uses the new certificate without a restart; enroll
commands printed before carry the old fingerprint and no longer work. The previous
certificate stays in `server.old.crt`. Renewing the CA is not supported: before it expires,
the computers must enroll with a new server.

**Clocks.** Every report carries the time of the computer; a difference of more than 10
minutes to the server raises the `clock` alert. A client with an expired or not yet valid
certificate, or a TLS error from a clock far off, says so with the local time. Offline-signed
versions are signing times: `group export` adds the published version, and `sign` picks a
higher one and warns when the published version is later than its own clock, so an admin
computer with a clock behind cannot produce a version the computers refuse as older.

## Operations

### Packages

`packaging/server/build-packages.sh VERSION [GOARCH...]` builds a .deb and an .rpm of the
server for amd64 and arm64 (`dist/server/`); the workflow `server-packages` builds them for
every change and attaches them to a release. The packages install
`/usr/bin/portmanagster-server`, the systemd unit `portmanagster-server.service` and
`/etc/default/portmanagster-server` (a config file, kept on upgrades). They do not start
anything on install:

```bash
sudo apt install ./portmanagster-server_1.2.0-1_amd64.deb    # or: sudo rpm -i --nosignature portmanagster-server-1.2.0-1.x86_64.rpm
sudo portmanagster-server --dir /var/lib/portmanagster init --host pm.example.lan --host 192.168.1.10
sudoedit /etc/default/portmanagster-server                    # PORTMANAGSTER_ARGS: listen addresses, --client-url, --alert-webhook
sudo systemctl enable --now portmanagster-server
```

The service runs as root (the commands on the host open the same root-only directory) but
without any capability, with `NoNewPrivileges`, a read-only system except
`/var/lib/portmanagster`, a private `/tmp` and a filter of system calls. It starts only when
the data directory holds `ca.crt`, so an install without `init` does nothing. The admin UI
listens on `127.0.0.1:8444` by default; reach it with an SSH tunnel
(`ssh -L 8444:127.0.0.1:8444 pm.example.lan`) or change the address and `--client-url`.
The packages are not signed: rpm 6 (Fedora 45 and later) refuses them without
`--nosignature`; check the SHA-256 of the release instead.
Removing the package stops the service; a purge keeps `/var/lib/portmanagster`, which holds
the keys of all enrolled computers.

### Container image

`packaging/server/build-image.sh` builds the image `portmanagster-server:dev` with podman or
docker (`--tag NAME`, `--context-only --out DIR` writes only the build context). CI
(`.github/workflows/server-image.yml`) builds it for amd64 and arm64 and runs it; started by
hand with a tag, it pushes `ghcr.io/OWNER/portmanagster-server:TAG` and `:latest`.

The image holds only the static binary, a CA bundle and `/etc/passwd`: no shell, no package
manager. It runs as user 65532 without root; the data directory `/var/lib/portmanagster` is
a volume. The entrypoint is `portmanagster-server --dir /var/lib/portmanagster`, so every
command of the server takes the same arguments as on a host; the default command is `serve
--listen :8443 --admin-listen :8444`.

```bash
podman volume create portmanagster
podman run --rm -v portmanagster:/var/lib/portmanagster IMAGE init --host pm.example.lan --host 192.168.1.10
podman run -d --name portmanagster --restart unless-stopped -v portmanagster:/var/lib/portmanagster \
  -p 8443:8443 -p 127.0.0.1:8444:8444 IMAGE
podman exec portmanagster portmanagster-server --dir /var/lib/portmanagster admin add alice
podman exec portmanagster portmanagster-server --dir /var/lib/portmanagster token create --group office --url https://pm.example.lan:8443
```

Publish the admin port only on `127.0.0.1` (plain HTTP; reach it with an SSH tunnel) or give
the UI a certificate (`--admin-cert`, `--admin-key` on a mounted path, plus `--admin-url`).
To pass other flags, give the whole command after the image, e.g. `IMAGE serve --listen :8443
--admin-listen :8444 --client-url https://pm.example.lan:8443 --alert-webhook URL`.
Commands that change data (`group`, `policy`, `token`, `admin`) run with `exec` in the running
container or with `run --rm` on the same volume; the database allows both at once.

Backup and restore: `podman exec portmanagster portmanagster-server --dir
/var/lib/portmanagster backup create --out - > pm-backup.tgz`; restore into a new, empty
volume with `podman run --rm -v NEW:/var/lib/portmanagster -v ./pm-backup.tgz:/b.tgz:ro IMAGE
restore /b.tgz` (the file must be readable by user 65532). Upgrade: back up, then start a new
container of the new image on the same volume.

### Monitoring

`status` checks the data directory without the running server: the database opens and passes
SQLite's `quick_check`, the CA and the server certificate are valid for more than 30 days,
no client certificate passed the renewal point without a renewal, and, with
`--max-backup-age`, the last `backup create` or `backup run` is younger than that. `--url` also calls the
client API (`GET /v1/policy-key` over TLS against the CA of the data directory), so it shows
a server that is down or not reachable. `status --check` prints one line and exits with the
codes of the Nagios plugin convention, as `portmaster-core status --check`: 0 OK, 1 WARNING,
2 CRITICAL, 3 UNKNOWN. `--json` prints all checks. It runs as root, like the admin commands:

```bash
portmanagster-server --dir /var/lib/portmanagster status --check --max-backup-age 26h \
  --url https://127.0.0.1:8443
# OK - 6 checks passed
```

`serve --metrics-listen ADDR` serves Prometheus metrics at `http://ADDR/metrics` (plain
HTTP, off by default). They hold no keys or tokens but show the size and state of the
network: listen on localhost or an internal address and let the firewall keep the rest out.

| Metric | Labels | Meaning |
|---|---|---|
| `portmanagster_computers` | group, state | Enrolled computers, `active` or `revoked` |
| `portmanagster_computers_policy` | group, policy | Active computers by policy state (current, pending, ...) |
| `portmanagster_computers_silent` | group | Active computers without contact for the silent time of the group |
| `portmanagster_client_certs_due` | | Client certificates past the renewal point |
| `portmanagster_alerts_open` | kind, level | New or acknowledged alerts |
| `portmanagster_groups`, `portmanagster_tokens_valid` | | Groups, unused enrollment tokens |
| `portmanagster_enrollments_total`, `_enrollments_refused_total` | | Enrollments since the start, and refused ones (bad token) |
| `portmanagster_policy_pulls_total`, `_reports_total`, `_requests_denied_total` | | Client API requests since the start |
| `portmanagster_database_bytes` | | Database and write-ahead log |
| `portmanagster_cert_expiry_timestamp_seconds` | cert (`ca`, `server`) | End of the certificates |
| `portmanagster_last_backup_timestamp_seconds` | | Last `backup create` or `backup run` (missing before the first) |

Example alert rules:

```yaml
- alert: PortmanagsterSilentComputers
  expr: sum(portmanagster_computers_silent) > 0
  for: 1h
- alert: PortmanagsterCertificate
  expr: portmanagster_cert_expiry_timestamp_seconds - time() < 30 * 86400
- alert: PortmanagsterBackup
  expr: time() - portmanagster_last_backup_timestamp_seconds > 26 * 3600
- alert: PortmanagsterRefusedEnrollments
  expr: increase(portmanagster_enrollments_refused_total[1h]) > 10
```

Zabbix and Icinga: see `integrations/rmm/README.md`.

### Limits and load test

`portmanagster-loadtest` simulates enrolled computers: each enrolls with a token, then pulls
and verifies its policy and sends a report with a full block summary (200 entries, 50 apps,
about 25 KB) every `--interval`, as the client module does every 5 minutes. Use a test server:
the computers stay enrolled.

```bash
portmanagster-server --dir /srv/pm-test group create load
portmanagster-server --dir /srv/pm-test group block-summary load on
portmanagster-server --dir /srv/pm-test token create --group load --uses 1000 >tokens   # once per 1000 computers; keep only the tokens, one per line
portmanagster-server --dir /srv/pm-test serve --listen 127.0.0.1:8443 --metrics-listen 127.0.0.1:9464 &
portmanagster-loadtest --url https://127.0.0.1:8443 --ca /srv/pm-test/ca.crt --tokens-file tokens \
  --clients 1000 --interval 5m --duration 15m --metrics-url http://127.0.0.1:9464/metrics --pid $!
```

The tokens come from `--tokens-file` or `PORTMANAGSTER_LOADTEST_TOKENS`, never from the command
line. CI runs a small load (`TestRun` in `mgmt/loadtest`: 12 computers, two tokens) with every
change.

Measured on one laptop (Intel i7-14700HX, 28 threads, NVMe), server and load on the same
host, every report with a full block summary (the worst case; a real summary has the
entries of 5 minutes and is usually much smaller):

| Computers | Interval | Requests/s | Errors | Pull p50 / p99 | Report p50 / p99 | Server CPU | Peak memory |
|---|---|---|---|---|---|---|---|
| 1,000 | 5 min | 6.7 | 0 | 4 / 9 ms | 6 / 13 ms | 4% of a core | 64 MiB |
| 5,000 (6,000 enrolled) | 5 min | 33 | 0 | 4 / 11 ms | 6 / 14 ms | 18% of a core | 190 MiB |
| 5,000 more (11,000 enrolled) | 30 s | 333 | 0 | 15 / 186 ms | 28 / 191 ms | 1.2 cores | 565 MiB |

Enrollment took 1 s for 1,000 and 7 s for 5,000 computers (20 at a time). The last row is
the load of about 50,000 computers at the 5-minute interval: the server still answers every
request, but the database is used by one request at a time, so latency grows with the load.
Plan for up to 10,000 computers per server with full block summaries.

What grows and what is slow, at these numbers:

- **Block summaries** are summed per computer and hour: a computer adds up to 200 rows per hour,
  about 350 bytes each with the index and the sums. 1,000 computers with full summaries add
  up to 70 MB per hour, about 1.7 GB per day, and keep `--block-retention` (30 days) of it. Turn
  `group block-summary` on only where needed, or lower `--block-retention`.
- **The page "Blocks" and `blocks`** read hourly sums over all computers, which the server
  writes every 30 seconds next to the per-computer rows: with 11,000 computers and 2.2 million
  rows in one hour, `blocks --since 1h` takes 0.4 s (15 s before the sums), `--since 720h`
  0.4 s. With 5,000 computers and `blocks` every 30 seconds during the run, pulls stayed at
  p99 36 ms and reports at 43 ms. Filtered by one computer, they read its own rows. The sums
  keep the group of a computer at the time of the block; the column "Computers" counts the
  computers now in the group.
- **The computer list, the dashboard, the metrics and the silent check** load every computer:
  a metrics scrape took 9 ms with 1,000, 43 ms with 6,000 and 190 ms with 11,000 computers.

### Backup

`backup create --out FILE` writes a tar.gz with the database (a consistent copy with
`VACUUM INTO`, so the server can keep running), the CA, the server certificate and the
policy keys, the previous and next keys of a rotation, the offline public key and its chain,
and a manifest with a SHA-256 hash of each file. The file is created with mode 0600 and
holds the private keys of the CA and of the policy: whoever has it can impersonate the
server. Keep it encrypted and away from the server (e.g. `backup create --out - | age -r ...`
or restic). The offline key is not on the server and not in the backup; keep it on the
admin computer and back it up there.

`backup verify FILE` restores the backup into a temporary directory and checks it: hashes,
required files, the keys and certificates load, and SQLite's integrity check.

`backup run` does both and only then stores the backup: in `--out-dir` as
`portmanagster-YYYYMMDD-HHMMSS.tgz` (mode 0600), optionally through `--filter CMD` (a shell
command from stdin to stdout, e.g. `age -r age1...` with `--suffix .age`), and/or handed to
`--pipe CMD` on stdin (e.g. `restic backup --stdin --stdin-filename
"$PORTMANAGSTER_BACKUP_NAME"`). `--keep N` (default 14) removes the oldest files with the
same suffix after a good run; other files in the directory are not touched. A failed backup,
check, filter or pipe exits non-zero and keeps the older files. A good run is recorded: the
dashboard of the admin UI shows its age (in orange when there is none or it is older than
48 hours), and so do `status --max-backup-age` and the metrics.

The packages bring a daily timer for it, off until enabled. Its settings are in
`/etc/default/portmanagster-server-backup` (`BACKUP_DIR`, `BACKUP_KEEP`, `BACKUP_FILTER`,
`BACKUP_SUFFIX`, `BACKUP_PIPE`):

```bash
systemctl enable --now portmanagster-server-backup.timer   # daily at 02:30 (+ up to 30 min)
systemctl start portmanagster-server-backup.service        # once, now
systemctl list-timers portmanagster-server-backup.timer
journalctl -u portmanagster-server-backup.service          # a failed run fails the unit
```

Copy the files off the host (or use `BACKUP_PIPE`): a backup on the server's own disk does
not survive the loss of that disk. Pair the timer with the health check:
`status --check --max-backup-age 26h` turns WARNING when a run is missed or failed.

In the container image there is no timer; a timer or cron job on the host runs `docker exec
pms portmanagster-server --dir /var/lib/portmanagster backup run --pipe 'cat'
>/srv/backups/pm-$(date +%F).tgz`, which writes only a verified backup to the host.

A backup is as old as its last run: computers enrolled after it are unknown to the restored
server and must enroll again; policy changes after it are lost (see below).

### Restore on a new host

1. Stop the old server if it still runs (`systemctl stop portmanagster-server`).
2. Install the package on the new host, do not run `init`.
3. `portmanagster-server --dir /var/lib/portmanagster restore FILE`. The directory must be
   missing or empty (an empty directory, such as a container volume, is kept). The backup is checked like `backup verify` in a temporary directory and
   moved into place only when it is complete; the audit log records `server.restore`.
4. Give the new host the DNS name or address of the old one (the computers check the
   server certificate against the CA and the host name they enrolled with). With a new name,
   `cert renew-server --host NEW` issues a certificate for it, but the computers still use
   the old URL: they must enroll again unless the old name points to the new host.
5. `systemctl enable --now portmanagster-server`. The computers keep their certificates,
   their pinned policy key and offline key, and continue with their next pull; `computer
   list` shows them as they report.

Policy versions come from the database. The computers may have applied policies of the lost
server that are newer than the backup, and refuse older versions as a rollback; so `restore`
raises the policy sequence by 1,000,000 (the audit entry says so), and the first pull from
the restored server applies its policy at once. Changes made after the backup are lost:
repeat them. Should a computer still be ahead (more than a million changes since the
backup), it refuses one pull and its report moves the sequence above its version. With
offline signing, the computers keep a newer signed group policy than the one in the backup:
publish the group again with a new signature.

For 15 minutes after its start the server raises no silent or backup alerts: after an outage
every computer looks silent until its next pull (every 5 minutes) and report.

### Warm standby

High availability is not a goal: while the server is down, the computers keep enforcing their
last policy, and nothing but enrollments, policy changes and the central view waits for it.
A warm standby shortens the outage from "reinstall and restore" to a few minutes:

1. Install the package on a second host; do not run `init` and do not enable the service.
2. Copy every verified backup of the primary to the standby, e.g. with `BACKUP_PIPE` in
   `/etc/default/portmanagster-server-backup` of the primary (an SSH key of root that may
   only write this file), or with restic. Keep the files root-only: they hold the CA and the
   policy keys.
   ```bash
   BACKUP_PIPE="ssh root@standby 'umask 077; cat >/var/backups/pm-latest.tgz.part && mv /var/backups/pm-latest.tgz.part /var/backups/pm-latest.tgz'"
   ```
3. On the standby, check the copy every day: `portmanagster-server backup verify
   /var/backups/pm-latest.tgz` (a cron job or timer that alerts when it fails).
4. Failover, when the primary is lost:
   ```bash
   systemctl stop portmanagster-server            # on the primary, if it still runs
   portmanagster-server --dir /var/lib/portmanagster restore /var/backups/pm-latest.tgz
   # point the DNS name (or move the IP address) the computers enrolled with to the standby
   systemctl enable --now portmanagster-server portmanagster-server-backup.timer
   portmanagster-server --dir /var/lib/portmanagster status --check --url https://127.0.0.1:8443
   ```
   The computers keep their certificates and pinned keys and continue with their next pull;
   use a short DNS TTL (e.g. 300 s) for the name. Computers enrolled with an IP address need
   that address on the standby.
5. Never run both: two servers with the same keys and diverging databases hand out
   different policies under the same sequence. When the old primary comes back, wipe its data
   directory or make it the new standby.

Lost with a failover: everything after the restored backup. Computers enrolled after it are
unknown to the standby (they get 403, raise no alert on the server, and must enroll again with
a new token); policy, group and token changes after it must be repeated; reports, alerts and
the audit log since then are gone. With a daily backup that is at most one day; run the
backup timer more often (`systemctl edit portmanagster-server-backup.timer`) to lose less.

The failover is tested by `TestWarmStandby` (two servers, one client, policy changes after
the backup) and was run with a Portmaster client in the Linux VM: the first pull from the
standby applied its policy without a refused pull and without alerts.

### Upgrades

- Back up before every upgrade (`backup create`, `backup verify`).
- Install the new package; it restarts the running service. The schema of the database is
  migrated on start; new columns are added, none removed.
- A downgrade after an upgrade that added columns is not tested; restore the backup taken
  before the upgrade instead.
- Clients and server talk a versioned JSON API; new fields are ignored by older clients, so
  the server can be upgraded before the computers.
- Enroll commands printed before a renewal of the server certificate carry the old
  fingerprint; print new ones with `token create`.

## Phases

| Phase | Content | Done when |
|---|---|---|
| A | Server (init, CA, tokens, groups, computers, policies; admin CLI over Unix socket); client module with enroll, pull, signed policy, apply via `service/sync`, drift correction, status report; `manage` commands | VM test: Linux and Windows client enroll, get a policy, a local change is reverted, an offline client applies the stored policy at boot, a revoked client is rejected, a tampered/old policy is refused |
| B | Policy layer in `base/config` and `service/profile`; locked settings rejected by API and shown in the UI; policy endpoint rules | Locked setting cannot be changed in UI/API; app profile cannot override it; unmanaged install behaves as before (smoke tests) |
| C | Web UI for admins (computers, versions, health, groups, policies, recent blocks); admin accounts with passkeys/TOTP; blocked-connection summaries and alerts (malware list hits, new apps with network access) | Admin can do in the UI everything the CLI does |
| D | Hardening: offline policy signing (sign on an admin machine, server only distributes), key rotation, certificate renewal edge cases, server backup/restore docs, packaging | Server compromise alone cannot push a policy when offline signing is used |

Phase A is the first PR series; each phase ships on its own and is usable.

## Phase B plan

### How settings work today

- `base/config`: each option has `activeValue` (user, from `config.json`), `activeDefaultValue`
  (set at runtime, e.g. `core/enableProcessDetection` on some systems) and
  `activeFallbackValue` (registration default); `getValueCache` returns the first that is set.
  Writes go through `setConfigOption` (UI via the `config:` database, `settings import` of a
  single key, API keys) and `ReplaceConfig` (loading `config.json`, `settings import`).
- `service/profile`: a LayeredProfile is the app profile layers plus the global settings. The
  `wrap*Option` functions return the first layer that sets the key, else the global value; the
  `Match*` functions check the endpoint lists of the layers first, then the global list;
  `MatchFilterLists` uses the first layer that sets `filter/lists`. So **an app profile wins
  over every global setting**, including endpoint rules and filter lists.
- Profile writes (UI, `profile import`, the managed module) pass the database hook `PrePut` in
  `service/profile/database.go`, which validates the profile config.

### Semantics

- **Locked settings** (`locked` in the policy) are enforced: their policy value has the highest
  precedence, in the global settings and in every app profile. Writes that change them are
  refused with "managed by policy". User values stay stored but have no effect while locked.
- **Unlocked policy settings** become a **policy default**: they replace the default, a local
  admin may override them, and the override is reported (not reverted). This replaces the drift
  correction of phase A for unlocked keys; an admin who wants a value kept locks it.
- **Policy rules** (`rules.endpoints`, `rules.serviceEndpoints`) are evaluated before all app
  profile and global rules. They cannot be overridden; an app can only decide what the policy
  rules leave open. Typical use: organisation-wide blocks and the allowed management/backup
  servers.
- **Leave** (`manage leave`) copies the policy values into the user values before clearing the
  layer, so a computer keeps its configuration when it leaves management (as in phase A).
- Unmanaged installs: the layer is empty; behaviour and performance are unchanged.

Precedence after phase B (first that is set wins):

| Global setting | In an app profile |
|---|---|
| policy locked value | policy locked value |
| user value | app profile layers |
| policy default | global setting (left column) |
| runtime default, registration default | |

Endpoint rules: policy rules, then app profile rules, then global rules.

### Steps

| Step | Content | Done when |
|---|---|---|
| B1 | `base/config`: per option `policyValue` and `locked`; `config.SetPolicy(values, locked)` replaces the layer atomically, keeps values of keys not yet registered and applies them at registration; `getValueCache` order as above. `setConfigOption` and `sync.ImportSettings` refuse locked keys (`config.ErrLockedByPolicy`); `ReplaceConfig` keeps them stored but inert. The option record gets `PolicyValue`, `Locked` and an annotation for the UI. `settings export` exports user values only, with `--effective` for the values in force. | Unit tests: precedence, refused writes, pending keys, release level, concurrent reads (race test) |
| B2 | `service/profile`: `wrap*Option` and `MatchFilterLists` skip the app layers for locked keys; `MatchEndpoint` / `MatchServiceEndpoint` check the policy rules first. `PrePut` refuses a save that sets or changes a locked key (existing values stay, inert), so the UI and `profile import` get a clear error. A change of the policy bumps the revision of all active layered profiles. Special profiles written by the Portmaster itself (the global config profile, the built-in profiles) are exempt from the `PrePut` check. | Unit tests with a layered profile: locked key ignores the app value, unlocked key does not; policy rule wins over an app allow rule |
| B3 | Managed module and server: apply through `SetPolicy` instead of the settings import; apply the stored policy in `managed.New`, i.e. before interception starts, so there is no unmanaged window at boot; `policy.Policy.Rules` and `portmanagster-server group rules NAME FILE`; the report lists overridden unlocked keys instead of corrected ones; `leave` copies the values. | End to end test client/server: locked, unlocked and rules arrive; leave keeps the values |
| B4 | UI (Angular): locked settings are read-only with "Managed by your organisation" in the global and the app settings; policy defaults show their origin; a small "Managed" panel (server, group, policy version, last pull). | UI build; manual check in the browser against a managed core |
| B5 | VM tests Linux and Windows, step "Management" extended: a locked setting cannot be changed through the config API, `settings import` or an app profile; a policy rule blocks a domain that an app profile allows (curl from a profiled binary); an overridden unlocked setting is reported; the full smoke test without enrollment is unchanged. | Both VMs pass |

Status: B1–B5 are done. The VM smoke tests (step "Management") check on Linux and Windows:
- a locked setting is in force over the user value and cannot be changed through `settings
  import`, the config API (`sync/single-setting/import`) or an app profile;
- a policy rule blocks a domain that the app profile of curl allows;
- with locked filter lists the global config profile is updated without errors;
- an overridden default is reported;
- offline start, refused old and tampered policies, revocation, and leave keeping the values.

The own connections of the Portmaster (updates, DNS, the management pull) are allowed before
any profile or policy check, so a locked setting such as the default action cannot block them.

Order: B1 → B2 → B3 (each a PR, usable on its own: B1/B2 without B3 change nothing, as the
layer stays empty), then B4 and B5. B4 can run in parallel with B3.

### Risks

- Hot path: the `wrap*Option` functions run per connection. The locked check must be a lookup
  in an immutable snapshot taken at refresh time, not a config call per read.
- Boot order: options are registered in the modules' constructors; the pending values of
  `SetPolicy` cover keys that are not registered yet when `managed.New` runs.
- `core/enableProcessDetection` and other runtime defaults: a policy default for the same key
  sits above the runtime default; locking such a key overrides the system detection. The
  server should warn when it is locked.
- Upstream merges: `base/config` and `service/profile` are upstream code; the changes are kept
  small and in separate files where possible.

## Phase C plan

Phase C gives admins a web UI on the server: everything the CLI does, plus a view of what the
clients block and alerts. The CLI stays; both work on the same database.

### Decisions

- **UI technology: server-rendered HTML in the server binary.** Go `html/template` pages with
  a few lines of plain JavaScript (passkey ceremony, confirm dialogs), embedded with
  `go:embed`. No Node build for the server, one static binary, a strict Content Security
  Policy (`default-src 'self'`, no inline scripts), and the handlers are tested with
  `httptest` like the client API. The Angular code of the Portmaster app is not reused: it is
  built around the local portapi and its websocket database, and would put a large build and
  dependency tree into the server. (This settles the open question below.)
- **Separate admin listener.** `serve --admin-listen 127.0.0.1:8444` (default: localhost only).
  The client API on `:8443` stays as it is (mutual TLS, no admin routes). Admins reach the UI
  through an SSH tunnel, or bind it to the LAN with a certificate the browsers trust
  (`--admin-cert/--admin-key`, e.g. from the company PKI or ACME). Reason: passkeys
  (WebAuthn) need a secure context, which `http://localhost` is and a page with a certificate
  warning is not; the internal CA of the client API is not trusted by browsers.
- **Admin accounts with passkeys, TOTP as fallback.** No passwords. The first account is
  created on the server host: `portmanagster-server admin add NAME` prints a one-time setup
  link (15 min); opening it registers a passkey, or a TOTP secret if the browser has no
  passkey support. Library for WebAuthn: `github.com/go-webauthn/webauthn` (new dependency,
  needs approval to download); TOTP (RFC 6238) is small enough to implement with
  `crypto/hmac`. `admin list|remove|reset NAME` on the CLI; a removed or reset admin loses all
  sessions.
- **Roles: `admin` and `viewer`.** Viewers see everything and change nothing. Finer roles
  (per group) only if needed later.
- **Sessions:** random 256-bit ID in a cookie (`Secure` unless on localhost, `HttpOnly`,
  `SameSite=Strict`), stored hashed in SQLite, 12 h lifetime, 30 min idle timeout. Every
  POST carries a CSRF token bound to the session; login is rate-limited per account and IP.
- **Audit log:** every change (UI and CLI) is written to an `audit` table: time, actor
  (`admin:NAME` or `cli`), action, object, and a summary of the change (e.g. the keys that
  changed in a group policy, not the full values of large lists). Shown in the UI, readable
  with `portmanagster-server audit [--since]`. Not editable through the UI.

### Blocked-connection summaries (opt-in per group)

- A group setting `blockSummary` (off by default). When it is on, the client adds a summary to
  each report: per (app, verdict reason, filter list or rule, domain or IP) the number of
  blocked connections since the last report, from netquery, capped at the 200 largest entries.
  No allowed connections, no connection lines, no user names.
- The server keeps the summaries for `--block-retention` (default 30 days) and aggregates them
  per group and computer. The UI shows "recent blocks" per computer and per group, filterable by
  app, list and domain.
- The opt-in is shown on the group page and in the client's Managed panel ("Your organisation
  receives a summary of blocked connections"), so users and works councils can see it.

### Alerts

Computed on the server from reports and summaries; shown on the dashboard and, if configured,
sent as JSON to a webhook (`--alert-webhook URL`, e.g. for an RMM tool, Matrix or a mail
gateway). Each alert has a state (new, acknowledged) and is audited when acknowledged.

| Alert | Source |
|---|---|
| Computer silent for more than N hours (per group, default 24) | `last_seen` |
| Interception off, core module errors | report status |
| Policy refused or settings not applied | report `refused`, last error |
| Policy default overridden locally | report `overridden` (info level) |
| Hit on a malware filter list (`MAL` and the malware lists of the index) | block summary |
| New app with network access on a computer | block summary and a new "apps" list in the report (app name and path hash, opt-in with the summary) |

### UI pages

- **Dashboard:** number of computers per state (ok, problems, silent, revoked), open alerts,
  computers not on the current policy.
- **Computers:** list with filters (group, state, OS, version); detail page with the last
  report, health, applied version, overridden and refused settings, recent blocks; revoke,
  move to another group.
- **Groups:** create, delete (only if empty); settings editor (YAML/JSON as in the CLI, with a
  lock checkbox per key; the clients validate the values and report invalid or unknown keys as
  `refused`, which the group page lists per computer),
  profiles (upload, list, remove), rules editor, block summary opt-in, silent threshold.
- **Enrollment:** create a token for a group, show the enroll command with both fingerprints,
  list and revoke unused tokens.
- **Audit log** (C2, both roles) and **admins** (admin role only).

### Steps

| Step | Content | Done when |
|---|---|---|
| C1 | Admin listener, accounts (`admin add/list/remove/reset`), passkey and TOTP login, sessions, CSRF, rate limit, audit table (CLI changes audited too), empty dashboard. | Handler tests: login, logout, expiry, CSRF refused, viewer cannot POST; manual check with a passkey in the browser over an SSH tunnel |
| C2 | Read-only pages: dashboard, computers (list, detail), groups, tokens, audit log. | Handler tests; browser check against a server with enrolled VMs |
| C3 | Write actions: group create/delete/settings/profiles/rules, token create/revoke, computer revoke/move. Same validation as the CLI (shared functions moved from `cmds/portmanagster-server` into `mgmt/server`). | Everything the CLI does works in the UI (checked against the command list); every change is in the audit log |
| C4 | Block summaries: client part in `service/managed` (netquery aggregate, opt-in from the policy, cap), report field, server storage with retention, "recent blocks" views, notice in the client's Managed panel. | Unit tests; VM test: a blocked domain shows up on the server with app and list |
| C5 | Alerts and webhook. | Unit tests per rule; VM test: silent computer and a `MAL` hit raise alerts, the webhook receives them |

Order: C1 → C2 → C3; C4 can start after C1 (client and report part are independent of the UI);
C5 after C4.

### Risks

- **Attack surface:** the admin UI can change every firewall. Mitigations: localhost-only
  default, no passwords, CSRF tokens, strict CSP, no inline scripts, `html/template` escaping,
  audit log; policy signing stays as it is, so a UI bug cannot bypass the clients' signature
  check, but can produce a signed bad policy (phase D adds offline signing for that case).
- **Passkeys and TLS:** passkeys fail on a page with a certificate warning. The docs must make
  the SSH tunnel the default path and explain `--admin-cert`. TOTP works in any case.
- **Privacy:** block summaries are personal data in many jurisdictions (which app a person
  used, which domains were blocked). Off by default, per group, retention limited, visible to
  the user.
- **Report size:** summaries are capped per report; the server rejects reports above a limit.
- **SQLite growth:** summaries are aggregated per hour and pruned by retention in the existing
  database; no second database.

## Phase D plan

Phase D hardens the management against a compromised server and makes it easier to run.

| Step | Content | Done when |
|---|---|---|
| D1 | Offline signing of the group policies: offline key on an admin computer, `offline-key`, `group export`, `sign`, `group publish`, upload in the UI; the clients pin the key and apply only signed group policies. | Unit tests; VM test: an enrolled computer applies a signed policy, a draft change on the server does not reach it, a server without the offline key cannot push an unsigned policy |
| D2 | Key rotation: a new offline key announced in a statement signed by the old one; a new policy key announced in the policies before it is used; turning offline signing off with a statement of the offline key. | Unit tests and VM test of a rotation without re-enrolling |
| D3 | Certificate renewal: client certificates renewed before expiry with overlap on the server, server certificate renewal without a restart (clients check the CA and host name), clock alert and clear errors for a clock far off, signed versions robust against a clock behind. | Unit tests for each edge case; VM test: a client renews a short-lived certificate and keeps pulling across a server certificate renewal |
| D4 | Operations: backup and restore of the data directory (documented and tested), packages (systemd unit, deb/rpm), upgrade notes. | Restore on a fresh host, computers keep working |

All four steps are done.

## Security considerations

- **The server controls every firewall.** Mitigations: clients verify the policy signature
  (phase A), optional offline signing key (phase D1, see [Offline signing](#offline-signing)), admin access only on the server host
  until phase C, audit log of every policy change on the server.
- **Network attacker**: mutual TLS with pinned server certificate; policies are signed on top,
  so even a TLS break does not allow changing the firewall.
- **Stolen client certificate**: lets the thief read that computer's policy and send fake
  reports, nothing more; revoke the computer.
- **Replay/rollback**: policy version must increase; the client stores the highest version.
- **Local admin**: can always unenroll or uninstall (root); the server notices the silence.
  The policy layer stops casual changes, not a determined root user.
- **Availability**: a broken server never weakens a client: the last good policy stays.

## Privacy

Default report: version, health, policy state. Blocked-connection summaries (with the names
and path hashes of the apps that used the network) and connection lines are opt-in per group
and documented, so works councils and GDPR reviews can see what is
collected. No data leaves the self-hosted server.

## Open questions

- Enrollment and reports without any connection (request and response files), for computers
  that never reach the server; today they are enrolled once over the network and then get
  policy files (see [Computers without a connection](#computers-without-a-connection-to-the-server)).
- Name and default port of the server (`portmanagster-server`, 8443 assumed here).
