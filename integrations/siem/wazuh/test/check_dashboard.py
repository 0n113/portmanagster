"""Indexes the alerts of the manager into the indexer, imports the dashboard
and checks it. Used by test-dashboard.sh.
Usage: check_dashboard.py ALERTS_JSON INDEXER_URL DASHBOARD_URL NDJSON TEMPLATE"""

import json
import sys
import urllib.request
import uuid

ALERTS, INDEXER, DASH, NDJSON, TEMPLATE = sys.argv[1:6]
PATTERN = "wazuh-alerts-*"


def call(method, url, body=None, ctype="application/json", headers=None):
    req = urllib.request.Request(url, body, {"Content-Type": ctype, "osd-xsrf": "true", **(headers or {})},
                                 method=method)
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read())


def index_alerts():
    call("PUT", INDEXER + "/_template/wazuh", open(TEMPLATE, "rb").read())
    lines = []
    for line in open(ALERTS):
        a = json.loads(line)
        day = a["timestamp"][:10].replace("-", ".")
        lines.append(json.dumps({"index": {"_index": f"wazuh-alerts-4.x-{day}", "_id": a["id"]}}))
        lines.append(json.dumps(a))
    r = call("POST", INDEXER + "/_bulk?refresh=true", ("\n".join(lines) + "\n").encode(), "application/x-ndjson")
    assert not r["errors"], "bulk errors"


def import_dashboard():
    # The Wazuh dashboard creates this index pattern once it reaches the Wazuh API.
    call("POST", f"{DASH}/api/saved_objects/index-pattern/{PATTERN}?overwrite=true",
         json.dumps({"attributes": {"title": PATTERN, "timeFieldName": "timestamp"}}).encode())
    boundary = uuid.uuid4().hex
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"portmaster.ndjson\"\r\n"
            f"Content-Type: application/ndjson\r\n\r\n").encode() + open(NDJSON, "rb").read() + f"\r\n--{boundary}--\r\n".encode()
    return call("POST", DASH + "/api/saved_objects/_import?overwrite=true", body, f"multipart/form-data; boundary={boundary}")


def count(query):
    r = call("POST", INDEXER + "/wazuh-alerts-*/_count", json.dumps({"query": query}).encode())
    return r["count"]


def terms(query, field):
    r = call("POST", INDEXER + "/wazuh-alerts-*/_search", json.dumps(
        {"size": 0, "query": query, "aggs": {"t": {"terms": {"field": field, "size": 20}}}}).encode())
    return {b["key"]: b["doc_count"] for b in r["aggregations"]["t"]["buckets"]}


def main():
    index_alerts()
    results = []

    def check(name, got, want):
        results.append((got == want, name, got))

    r = import_dashboard()
    check("import", (r.get("success"), r.get("successCount"), r.get("errors")), (True, 13, None))

    # Every field of the visualizations is aggregatable in the index pattern.
    fields = call("GET", f"{DASH}/api/index_patterns/_fields_for_wildcard?pattern={PATTERN}")["fields"]
    aggregatable = {f["name"] for f in fields if f.get("aggregatable")}
    used = set()
    for line in open(NDJSON):
        o = json.loads(line)
        if o["type"] == "visualization":
            for agg in json.loads(o["attributes"]["visState"])["aggs"]:
                if "field" in agg["params"]:
                    used.add(agg["params"]["field"])
    check("fields aggregatable", sorted(used - aggregatable), [])

    # The queries of the panels, in query DSL, on the sample alerts.
    group = {"term": {"rule.groups": "portmaster"}}
    conn = {"bool": {"filter": [group, {"exists": {"field": "data.verdict"}}]}}
    lists = {"bool": {"filter": [group, {"exists": {"field": "data.filterLists"}}]}}
    status = {"terms": {"rule.id": ["100811", "100812", "100813"]}}
    check("blocked connections", count(conn), 10)
    check("blocked by filter lists", count(lists), 5)
    check("malware and phishing", count({"term": {"rule.id": "100803"}}), 2)
    check("status problems > 0", count(status) > 0, True)
    check("computers", terms(conn, "data.host"), {"pc-1": 7, "pc-2": 3})
    check("apps", terms(conn, "data.app"), {"Curl": 4, "Firefox": 3, "Updater": 2, "Sshd": 1})
    check("domains", terms(conn, "data.domain"), {"example.net.": 4, "doubleclick.net.": 3, "evil.example.": 2})
    check("filter lists", terms(lists, "data.filterLists"), {"TRAC": 3, "MAL": 2})
    check("inbound sources", terms({"term": {"rule.id": "100805"}}, "data.remoteIP"), {"198.51.100.7": 1})

    dash = call("GET", DASH + "/api/saved_objects/dashboard/portmaster")
    check("dashboard panels", len(json.loads(dash["attributes"]["panelsJSON"])), 12)

    for ok, name, got in results:
        print(f"{'ok  ' if ok else 'FAIL'} {name}: {got}")
    sys.exit(0 if all(ok for ok, _, _ in results) else 1)


main()
