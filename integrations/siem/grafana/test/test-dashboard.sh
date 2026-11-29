#!/usr/bin/env bash
# Loads the Grafana dashboard into Grafana with a Loki data source (podman or
# docker), pushes sample connection events into Loki and checks the result of
# every panel query.
# Usage: integrations/siem/grafana/test/test-dashboard.sh [grafana-image] [loki-image]
set -euo pipefail
cd "$(dirname "$0")"
GRAFANA_IMAGE="${1:-docker.io/grafana/grafana-oss:12.1.1}"
LOKI_IMAGE="${2:-docker.io/grafana/loki:3.5.3}"
ENGINE="$(command -v podman || command -v docker)"
NAME="portmaster-dash-test-$$"
WORK="$(mktemp -d)"
cleanup() {
	[[ -z "${SLEEP_PID:-}" ]] || kill "$SLEEP_PID" 2>/dev/null || true
	"$ENGINE" rm -f "$NAME-grafana" "$NAME-loki" >/dev/null 2>&1 || true
	"$ENGINE" network rm "$NAME" >/dev/null 2>&1 || true
	rm -f "$WORK/datasources/loki.yaml" "$WORK/dashboards/provider.yaml" "$WORK/dashboards/portmaster-connections.json"
	rmdir "$WORK/datasources" "$WORK/dashboards" "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

mkdir -p "$WORK/datasources" "$WORK/dashboards"
cat >"$WORK/datasources/loki.yaml" <<YAML
apiVersion: 1
datasources:
  - {name: Loki, uid: loki, type: loki, access: proxy, url: "http://$NAME-loki:3100", isDefault: true}
YAML
cat >"$WORK/dashboards/provider.yaml" <<YAML
apiVersion: 1
providers:
  - {name: portmaster, type: file, options: {path: /etc/grafana/provisioning/dashboards}}
YAML
cp ../portmaster-connections.json "$WORK/dashboards/"
chmod -R a+rX "$WORK"

"$ENGINE" network create "$NAME" >/dev/null
"$ENGINE" run -d --rm --name "$NAME-loki" --network "$NAME" -p 127.0.0.1::3100 "$LOKI_IMAGE" >/dev/null
# Anonymous admin: the test needs no login.
"$ENGINE" run -d --rm --name "$NAME-grafana" --network "$NAME" -p 127.0.0.1::3000 \
	-e GF_AUTH_ANONYMOUS_ENABLED=true -e GF_AUTH_ANONYMOUS_ORG_ROLE=Admin -e GF_AUTH_DISABLE_LOGIN_FORM=true \
	-e GF_ANALYTICS_REPORTING_ENABLED=false -e GF_ANALYTICS_CHECK_FOR_UPDATES=false -e GF_NEWS_NEWS_FEED_ENABLED=false \
	-v "$WORK/datasources:/etc/grafana/provisioning/datasources:ro,Z" \
	-v "$WORK/dashboards:/etc/grafana/provisioning/dashboards:ro,Z" \
	"$GRAFANA_IMAGE" >/dev/null
LOKI="http://$("$ENGINE" port "$NAME-loki" 3100 | head -1)"
GRAFANA="http://$("$ENGINE" port "$NAME-grafana" 3000 | head -1)"

for _ in $(seq 120); do
	curl -sf "$LOKI/ready" >/dev/null && curl -sf "$GRAFANA/api/dashboards/uid/portmaster-connections" >/dev/null && break
	sleep 2
done
curl -sf "$LOKI/ready" >/dev/null || { echo "Loki did not start" >&2; exit 1; }
curl -sf "$GRAFANA/api/dashboards/uid/portmaster-connections" | python3 -c 'import json,sys; d=json.load(sys.stdin)["dashboard"]; print("dashboard loaded:", d["title"], len(d["panels"]), "panels")'
python3 -I check.py "$LOKI" "$GRAFANA" ../portmaster-connections.json
if [[ -n "${KEEP:-}" ]]; then
	echo "Grafana: $GRAFANA/d/portmaster-connections (Ctrl-C to stop)"
	# In the background, so that Ctrl-C or kill runs the cleanup at once.
	sleep infinity &
	SLEEP_PID=$!
	wait
fi
