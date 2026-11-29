# SIEM integration

Ships Portmaster connection events (JSON lines) and health status to a SIEM.
`portmaster-core connections --cursor FILE` exports only connections not exported before,
so a timer can run it every minute and append to a log file that any shipper can tail, or
send them straight to a syslog server (see [Syslog](#syslog)).

## Privacy

The log contains every domain, IP and application each computer connects to. Restrict access
to the file (0600 root) and to the SIEM index, and set a retention period that matches your policy.
To reduce volume, add `--blocked` to `ExecStart` in the service to export only blocked connections.

## Setup (on each Portmaster host)

```sh
install -m 644 systemd/portmaster-connections-export.{service,timer} /etc/systemd/system/
install -m 644 logrotate/portmaster-connections /etc/logrotate.d/
install -m 644 tmpfiles/portmaster-connections.conf /etc/tmpfiles.d/
systemd-tmpfiles --create /etc/tmpfiles.d/portmaster-connections.conf
systemctl daemon-reload
systemctl enable --now portmaster-connections-export.timer
```

Check: `systemctl list-timers portmaster-connections-export` and `tail /var/log/portmaster/connections.json`.
Fields per line: `time`, `ended`, `host`, `id`, `verdict`, `reason`, `filterLists`, `direction`, `type`,
`profile`, `app`, `path`, `pid`, `domain`, `protocol`, `localIP`, `localPort`, `remoteIP`, `remotePort`,
`country`, `asn`, `asOwner`, `bytesSent`, `bytesReceived` (empty fields are omitted).

## Syslog

Without a log file and shipper: `portmaster-core connections --syslog URL` sends each connection
as one RFC 5424 message to a syslog server (rsyslog, syslog-ng, Graylog, Wazuh manager, most
SIEMs). The message is the JSON line of the connection; APP-NAME `portmaster`, MSGID
`connection`, HOSTNAME the computer, the time the start of the connection. Severity: warning when
a filter list blocked it, notice when otherwise blocked, dropped or failed, info else.

URLs: `udp://HOST` (port 514), `tcp://HOST` (601) or `tls://HOST` (6514), each with an optional
port and `?facility=NAME` (`user`, `daemon`, `auth`, `local0` to `local7`; default `daemon`).
TCP and TLS use octet counting (RFC 6587, RFC 5425). `tls://` checks the certificate of the
server against the system roots or the CA in `--syslog-ca FILE`, and its name against the host
in the URL. With `--cursor`, a connection that could not be sent is sent again by the next
run; over UDP lost messages are not noticed, so prefer TCP or TLS.

```sh
install -m 644 systemd/portmaster-connections-syslog.{service,timer} /etc/systemd/system/
install -m 600 default/portmaster-connections-syslog /etc/default/
# Set PORTMASTER_SYSLOG (and PORTMASTER_SYSLOG_ARGS, e.g. --blocked) in /etc/default/portmaster-connections-syslog.
systemctl daemon-reload
systemctl enable --now portmaster-connections-syslog.timer
```

On Windows, a scheduled task does the same (as SYSTEM, every minute):

```powershell
schtasks /Create /TN "Portmaster connections to syslog" /RU SYSTEM /SC MINUTE /MO 1 /F `
  /TR "`"C:\Program Files\Portmaster\portmaster-core.exe`" connections --cursor C:\ProgramData\Portmaster\connections-syslog.cursor --syslog tcp://siem.example.lan:601"
```

rsyslog receiving over TCP and writing the JSON to a file per host:

```
module(load="imtcp")
input(type="imtcp" port="601" ruleset="portmaster")
template(name="portmasterFile" type="string" string="/var/log/remote/%HOSTNAME%/portmaster.json")
template(name="portmasterJSON" type="string" string="%msg%\n")
ruleset(name="portmaster") {
  if $app-name == "portmaster" then action(type="omfile" dynaFile="portmasterFile" template="portmasterJSON")
}
```

The files then hold the same JSON lines as `/var/log/portmaster/connections.json`, so the Wazuh
agent config and rules below and the shipper snippets work on them too.

## Wazuh

1. Agent: add the contents of `wazuh/ossec-agent.conf` to the agent's `ossec.conf`
   (when the `full_command` check is pushed from the manager in `agent.conf`, the agent needs
   `logcollector.remote_commands=1` in its `local_internal_options.conf`), then
   `systemctl restart wazuh-agent`.
2. Manager: copy `wazuh/portmaster_rules.xml` to `/var/ossec/etc/rules/`, test with
   `/var/ossec/bin/wazuh-logtest`, then `systemctl restart wazuh-manager`.
3. Adjust the list IDs in rule 100803 (`MAL|PHISH|BAD`) to the filter lists you enabled.

Rules (IDs 100800-100899): blocked connection (5), blocked by filter list (7), malware/phishing list (10),
20 blocked from one app in 120 s (10), blocked inbound from a public address (6),
status check CRITICAL (12) / UNKNOWN (10) / WARNING (5).

`wazuh/test/test-rules.sh` checks every rule with `wazuh-logtest` in a Wazuh manager container
(podman or docker, default image `wazuh/wazuh-manager:4.14.1`) against the sample events in
`wazuh/test/events.tsv`. Run it after changing the rules.

### Wazuh dashboard

`wazuh/dashboards/portmaster.ndjson` holds a dashboard "Portmaster" with 12 visualizations of the
alerts of these rules (index pattern `wazuh-alerts-*`, the default of the Wazuh dashboard):
blocked connections, blocked by filter lists, malware/phishing hits and status problems as
numbers; alerts over time by rule; computers (`data.host`), apps and domains with blocked
connections; filter lists; malware and phishing hits by computer, app and domain; blocked
inbound connections from public addresses; status problems by agent.

Import: Wazuh dashboard → Dashboards Management → Saved objects → Import, choose the file
(with "Automatically overwrite conflicts" for an update). If your index pattern has another
ID, the import asks which one to use. Or by API:
`curl -X POST 'https://wazuh.example.lan/api/saved_objects/_import?overwrite=true' -H 'osd-xsrf: true' -u USER -F file=@portmaster.ndjson`.
Then open Dashboards → "Portmaster".

`wazuh/test/test-dashboard.sh` checks it end to end in containers (podman or docker, Wazuh
4.14.1 by default; manager, indexer and dashboard, about 3 GB of images): the manager turns
sample events (`wazuh/test/events.py`) and a CRITICAL status check into alerts with the rules
above, the alerts go into the indexer, the objects are imported into the dashboard, and the
test checks the import, that every field of the visualizations is aggregatable, and the
numbers of the panels. Indexer and dashboard run without the security plugin, so the test
needs no credentials. `KEEP=1` keeps it running to look at the dashboard.

## Other shippers

All tail `/var/log/portmaster/connections.json` (readable by root only; run the shipper with suitable rights).

Fluent Bit:
```ini
[INPUT]
    Name   tail
    Path   /var/log/portmaster/connections.json
    Tag    portmaster
    Parser json
[PARSER]
    Name        json
    Format      json
    Time_Key    time
    Time_Format %Y-%m-%dT%H:%M:%S%z
```

Promtail / Grafana Alloy (Loki), Promtail syntax:
```yaml
scrape_configs:
  - job_name: portmaster
    static_configs:
      - targets: [localhost]
        labels: {job: portmaster, __path__: /var/log/portmaster/connections.json}
    pipeline_stages:
      - json:
          expressions: {verdict: verdict, direction: direction, app: app}
      - labels: {verdict:, direction:}
      - timestamp: {source: time, format: RFC3339}
```
(Keep high-cardinality fields such as `app` or `domain` out of labels. In Alloy use `loki.source.file` with `loki.process` and the same `stage.json` / `stage.labels` / `stage.timestamp`.)

Filebeat:
```yaml
filebeat.inputs:
  - type: filestream
    id: portmaster-connections
    paths: [/var/log/portmaster/connections.json]
    parsers:
      - ndjson:
          target: portmaster
          add_error_key: true
```

Graylog: ship with the Filebeat config above to a Beats input (JSON fields are extracted automatically),
or send GELF from Fluent Bit (`Name gelf`) to a GELF input.

## Grafana dashboard

`grafana/portmaster-connections.json` shows the connections from Loki: connections, blocked,
blocked by filter lists and computers in the time range; connections by verdict over time; the
computers, apps and domains with the most blocked connections; blocks per filter list; countries
and apps of allowed connections; and the latest connections a filter list blocked. A text box
filters by computer (regular expression on `host`).

It expects the labels of the Promtail config above: `job="portmaster"` and `verdict` (the other
fields are read from the JSON line). With the rsyslog receiver from [Syslog](#syslog), let
Promtail or Alloy read `/var/log/remote/*/portmaster.json` with the same pipeline.

Import: Grafana → Dashboards → New → Import, upload the file; choose the Loki data source in the
"Loki" selector at the top of the dashboard.
Or provision it with a file provider (`/etc/grafana/provisioning/dashboards/`).

`grafana/test/test-dashboard.sh` starts Loki and Grafana in containers (podman or docker,
default images `grafana/grafana-oss:12.1.1` and `grafana/loki:3.5.3`), loads the dashboard,
pushes sample events and checks the result of every panel query. `KEEP=1` keeps Grafana running
to look at it. Run it after changing the dashboard.
