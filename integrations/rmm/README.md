# Portmaster with RMM and monitoring tools

Scripts wrap `portmaster-core` (must run as root/SYSTEM):

| Script (`linux/*.sh`, `windows/*.ps1`) | Purpose |
|---|---|
| `portmaster-check` | `status --check`; exit 0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN (also when the binary is missing) |
| `portmaster-apply-settings FILE` | `settings import --validate`, then import (merge; `RESET=1` / `-Reset` to replace); non-zero on failure |
| `portmaster-enroll` | Enroll at a portmanagster management server unless enrolled: Linux env `SERVER`, `TOKEN`, `SERVER_FP`, `POLICY_KEY_FP` (`OFFLINE_KEY_FP`); Windows `-Server`, `-Token`, `-ServerFp`, `-PolicyKeyFp` (`-OfflineKeyFp`) or `PORTMASTER_SERVER`, `PORTMASTER_TOKEN`, ... Exit 0 enrolled (now or before), 1 failed, 2 missing values or enrolled at another server. The token goes to the core in the environment, not on its command line |
| `portmaster-backup DIR` | `backup create`: settings and all local app profiles to `DIR/portmaster-backup-<host>-<date>/`; keeps the last `KEEP` (default 14) / `-Keep`. Restore with `portmaster-core backup restore <that dir>` |

Linux binary: `/usr/lib/portmaster/portmaster-core` (override with `CORE=`).
Windows: parameter `-CorePath`, default `$env:ProgramFiles\Portmaster\portmaster-core.exe`.
**The Windows install path of the core has not been verified**; adjust `-CorePath` if needed.

## Enrollment at the management server

Create one token for the whole rollout, e.g. `portmanagster-server token create --group office
--valid 8h --uses 50`, and run `portmaster-enroll` on the computers with the printed values; a
computer that is enrolled already is skipped, so the script can run on every computer of a
site. Keep the token in the secret store of the RMM tool (Tactical RMM: a script argument
`{{global.portmaster_token}}` from a global key store value; MeshCentral: a script variable).
The audit log of the server lists every enrollment with the token ID (`audit`).

## Tactical RMM

Add the scripts under Settings > Script Manager (Shell for `.sh`, PowerShell for `.ps1`).
Create a Script Check on the agent/policy running `portmaster-check`: exit 0 = pass,
exit 1 = warning, exit 2 (and 3) = fail. Set the warning/error exit-code mapping in the
check's settings. Use `apply-settings` and `backup` as tasks (arguments: file path / target dir).

## MeshCentral

Upload the scripts under My Files / Scripts, then use "Run Commands" on a device or group,
or schedule them (Scripts > Schedule). Example one-off command:
`/usr/lib/portmaster/portmaster-core status --check`.

## Zabbix

Agent config (the agent user needs root, e.g. via sudo):

```
UserParameter=portmaster.status,sudo /usr/lib/portmaster/portmaster-core status
UserParameter=portmaster.check,sudo /usr/lib/portmaster/portmaster-core status --check; echo $?
```

`portmaster.status` returns JSON: use a dependent item with a JSONPath preprocessing step
(`$.ready`, `$.filtering`, `$.intelAgeHours`, `$.problems.length()`). For `portmaster.check`
use a "Regular expression" step or a trigger on the last character (exit code 0..3);
alternatively wrap `portmaster-check.sh`. Example trigger: last value of exit code `>=2`.

## Icinga / Nagios

The check output and exit codes follow the Nagios plugin convention.

NRPE (`nrpe.cfg`, with a sudoers entry for the nrpe user):
```
command[check_portmaster]=sudo /opt/portmaster/portmaster-check.sh
```
check_by_ssh (Nagios):
```
define command {
  command_name check_portmaster
  command_line $USER1$/check_by_ssh -H $HOSTADDRESS$ -l monitor -C "sudo /usr/lib/portmaster/portmaster-core status --check"
}
```
Icinga 2: use `check_by_ssh` / `nrpe` CheckCommand with `command` set the same way.

## The management server

`portmanagster-server status --check` follows the same convention; run it as root on the
server (see "Monitoring" in `docs/management-server.md`).

Zabbix (`UserParameter` on the server, with a sudoers entry for the agent user):
```
UserParameter=portmanagster.check,sudo /usr/bin/portmanagster-server --dir /var/lib/portmanagster status --check --max-backup-age 26h --url https://127.0.0.1:8443; echo $?
UserParameter=portmanagster.status,sudo /usr/bin/portmanagster-server --dir /var/lib/portmanagster status --json --max-backup-age 26h
```
Zabbix 6.0+ can also scrape `serve --metrics-listen` with an HTTP agent item and the
"Prometheus pattern" preprocessing step.

NRPE:
```
command[check_portmanagster]=sudo /usr/bin/portmanagster-server --dir /var/lib/portmanagster status --check --max-backup-age 26h --url https://127.0.0.1:8443
```

## Wazuh

Command monitoring in the agent `ossec.conf`:

```xml
<localfile>
  <log_format>command</log_format>
  <command>/usr/lib/portmaster/portmaster-core status --check</command>
  <alias>portmaster status</alias>
  <frequency>300</frequency>
</localfile>
```

When this block is pushed from the manager in `agent.conf`, the agent needs
`logcollector.remote_commands=1` in its `local_internal_options.conf`. A custom rule on the manager can alert when the
output starts with `CRITICAL`, e.g. a rule matching `<match>^CRITICAL</match>` on the
`ossec` command decoder output with a suitable level.

The Windows scripts are run by the Windows VM smoke test (`tools/vmtest/test-windows.sh smoke`):
import, rejection of an invalid file, backup rotation and restore of a backup.
