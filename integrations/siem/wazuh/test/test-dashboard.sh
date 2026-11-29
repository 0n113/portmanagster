#!/usr/bin/env bash
# Checks the Wazuh dashboard objects (dashboards/portmaster.ndjson) end to end
# in containers (podman or docker): the Wazuh manager turns sample connection
# events and a CRITICAL status check into alerts with portmaster_rules.xml, the
# alerts go into a Wazuh indexer, the objects are imported into a Wazuh
# dashboard and checked. The indexer and dashboard run without the security
# plugin, so the test needs no credentials.
# Usage: integrations/siem/wazuh/test/test-dashboard.sh [version]
set -euo pipefail
cd "$(dirname "$0")"
VERSION="${1:-4.14.1}"
ENGINE="$(command -v podman || command -v docker)"
NAME="pm-wazuh-dash-$$"
WORK="$(mktemp -d)"
cleanup() {
	[[ -z "${SLEEP_PID:-}" ]] || kill "$SLEEP_PID" 2>/dev/null || true
	"$ENGINE" rm -f "$NAME-mgr" "$NAME-idx" "$NAME-dash" >/dev/null 2>&1 || true
	"$ENGINE" network rm "$NAME" >/dev/null 2>&1 || true
	rm -f "$WORK/opensearch.yml" "$WORK/osd.yml" "$WORK/alerts.json" "$WORK/wazuh-template.json"
	rmdir "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

cat >"$WORK/opensearch.yml" <<YAML
network.host: "0.0.0.0"
node.name: "wazuh.indexer"
cluster.name: "wazuh-cluster"
path.data: /var/lib/wazuh-indexer
path.logs: /var/log/wazuh-indexer
discovery.type: single-node
compatibility.override_main_response_version: true
plugins.security.disabled: true
YAML
cat >"$WORK/osd.yml" <<YAML
server.host: 0.0.0.0
server.port: 5601
opensearch.hosts: http://$NAME-idx:9200
YAML
chmod -R a+rX "$WORK"

"$ENGINE" network create "$NAME" >/dev/null
"$ENGINE" run -d --name "$NAME-mgr" --network "$NAME" "docker.io/wazuh/wazuh-manager:$VERSION" >/dev/null
"$ENGINE" run -d --name "$NAME-idx" --network "$NAME" -p 127.0.0.1::9200 -e OPENSEARCH_JAVA_OPTS="-Xms1g -Xmx1g" \
	-v "$WORK/opensearch.yml:/usr/share/wazuh-indexer/config/opensearch.yml:ro,Z" "docker.io/wazuh/wazuh-indexer:$VERSION" >/dev/null
# The entrypoint of the image writes credentials into a keystore; start the
# dashboard directly instead, without the security plugin.
"$ENGINE" run -d --name "$NAME-dash" --network "$NAME" -p 127.0.0.1::5601 -v "$WORK/osd.yml:/tmp/osd.yml:ro,Z" \
	--entrypoint bash "docker.io/wazuh/wazuh-dashboard:$VERSION" -c \
	'/usr/share/wazuh-dashboard/bin/opensearch-dashboards-plugin remove securityDashboards >/dev/null; exec /usr/share/wazuh-dashboard/bin/opensearch-dashboards -c /tmp/osd.yml' >/dev/null

# Manager: the rules, the connection log and a status check that reports CRITICAL.
for _ in $(seq 60); do "$ENGINE" exec "$NAME-mgr" pgrep -x wazuh-analysisd >/dev/null 2>&1 && break; sleep 3; done
"$ENGINE" cp ../portmaster_rules.xml "$NAME-mgr:/var/ossec/etc/rules/portmaster_rules.xml"
"$ENGINE" exec -i "$NAME-mgr" sh -c 'mkdir -p /var/log/portmaster && touch /var/log/portmaster/connections.json &&
	cat >>/var/ossec/etc/ossec.conf &&
	/var/ossec/bin/wazuh-control restart >/dev/null 2>&1' <<'XML'
<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/portmaster/connections.json</location>
  </localfile>
  <localfile>
    <log_format>full_command</log_format>
    <command>echo 'CRITICAL: interception is not active'</command>
    <alias>portmaster-status</alias>
    <frequency>30</frequency>
  </localfile>
</ossec_config>
XML
sleep 10
python3 -I events.py | "$ENGINE" exec -i "$NAME-mgr" sh -c 'cat >>/var/log/portmaster/connections.json'
for _ in $(seq 40); do
	alerts="$("$ENGINE" exec "$NAME-mgr" sh -c 'grep -c "\"id\":\"1008" /var/ossec/logs/alerts/alerts.json' || true)"
	"$ENGINE" exec "$NAME-mgr" grep -q '"id":"100811"' /var/ossec/logs/alerts/alerts.json && [[ "$alerts" -ge 11 ]] && break
	sleep 3
done
"$ENGINE" exec "$NAME-mgr" cat /var/ossec/logs/alerts/alerts.json >"$WORK/alerts.json"
"$ENGINE" cp "$NAME-mgr:/etc/filebeat/wazuh-template.json" "$WORK/wazuh-template.json"
echo "alerts of the Portmaster rules: $(grep -c '"id":"1008' "$WORK/alerts.json")"

INDEXER="http://$("$ENGINE" port "$NAME-idx" 9200 | head -1)"
DASH="http://$("$ENGINE" port "$NAME-dash" 5601 | head -1)"
for _ in $(seq 100); do
	curl -sf "$INDEXER" >/dev/null && [[ "$(curl -s -o /dev/null -w '%{http_code}' "$DASH/api/status")" == 200 ]] && break
	sleep 3
done
python3 -I check_dashboard.py "$WORK/alerts.json" "$INDEXER" "$DASH" ../dashboards/portmaster.ndjson "$WORK/wazuh-template.json"
if [[ -n "${KEEP:-}" ]]; then
	echo "Dashboard: $DASH/app/dashboards#/view/portmaster (Ctrl-C to stop)"
	sleep infinity &
	SLEEP_PID=$!
	wait
fi
