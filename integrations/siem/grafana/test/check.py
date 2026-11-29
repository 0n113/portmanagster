"""Pushes sample connection events into Loki and runs every query of the
dashboard through the Grafana API. Used by test-dashboard.sh."""

import json
import sys
import time
import urllib.request

LOKI, GRAFANA, DASHBOARD = sys.argv[1], sys.argv[2], sys.argv[3]
NOW = time.time_ns()


def event(host, app, verdict, domain, minutes, lists=None, country="", direction="outbound"):
    ev = {"time": "", "host": host, "id": f"{host}-{app}-{domain}-{minutes}", "verdict": verdict,
          "direction": direction, "app": app, "domain": domain, "protocol": 6,
          "remoteIP": "192.0.2.10", "remotePort": 443}
    if country:
        ev["country"] = country
    if lists:
        ev["filterLists"] = lists
    ts = NOW - minutes * 60 * 10**9
    ev["time"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts / 1e9))
    return ts, ev


def sample():
    evs = []
    for i in range(10):
        evs.append(event("pc-1", "Firefox", "accepted", "example.org.", 50 - i, country="DE"))
    for i in range(6):
        evs.append(event("pc-1", "Curl", "blocked", "example.net.", 40 - i))
    for i in range(3):
        evs.append(event("pc-1", "Updater", "blocked", "malware.test.", 30 - i, lists=["MAL"]))
    evs.append(event("pc-1", "System", "dropped", "", 20, direction="inbound"))
    for i in range(5):
        evs.append(event("pc-2", "Firefox", "accepted", "example.com.", 45 - i, country="US"))
    for i in range(2):
        evs.append(event("pc-2", "Mail", "blocked", "phish.test.", 10 - i, lists=["PHISH", "MAL"]))
    return evs


def post(url, body):
    req = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = resp.read()
        return json.loads(data) if data else None


def push(evs):
    # The labels of the Promtail config in integrations/siem/README.md.
    streams = {}
    for ts, ev in sorted(evs, key=lambda e: e[0]):
        key = (ev["verdict"], ev["direction"])
        # Compact, like the JSON lines of portmaster-core.
        streams.setdefault(key, []).append([str(ts), json.dumps(ev, separators=(",", ":"))])
    post(LOKI + "/loki/api/v1/push", {"streams": [
        {"stream": {"job": "portmaster", "verdict": v, "direction": d}, "values": vals}
        for (v, d), vals in streams.items()]})


def query(expr, instant, host=".*"):
    expr = expr.replace("$host", host).replace("$__range", "1h")
    q = {"refId": "A", "datasource": {"type": "loki", "uid": "loki"}, "expr": expr,
         "queryType": "instant" if instant else "range", "maxLines": 1000, "intervalMs": 300000}
    resp = post(GRAFANA + "/api/ds/query", {"queries": [q], "from": "now-1h", "to": "now"})
    res = resp["results"]["A"]
    if "error" in res:
        raise RuntimeError(f"{expr}: {res['error']}")
    return res.get("frames", [])


def values(frames):
    """Returns {label value or "": last number} of metric frames."""
    out = {}
    for f in frames:
        fields = f["schema"]["fields"]
        vals = f["data"]["values"]
        for i, fld in enumerate(fields):
            if fld.get("type") == "number":
                labels = fld.get("labels") or {}
                name = ",".join(labels.values())
                out[name] = vals[i][-1]
    return out


def main():
    push(sample())
    dash = json.load(open(DASHBOARD))
    want = {
        "Connections": {"": 27}, "Blocked": {"": 12}, "Blocked by filter lists": {"": 5},
        "Computers": {"": 2},
        "Computers with blocked connections": {"pc-1": 10, "pc-2": 2},
        "Apps with blocked connections": {"Curl": 6, "Updater": 3, "Mail": 2, "System": 1},
        "Blocked domains": {"example.net.": 6, "malware.test.": 3, "phish.test.": 2},
        "Filter lists": {"MAL": 3, "PHISH": 2},
        "Countries (allowed)": {"DE": 10, "US": 5},
        "Apps (allowed)": {"Firefox": 15},
    }
    failed = 0
    # Loki may need a moment until pushed lines are queryable.
    for attempt in range(20):
        failed = 0
        report = []
        for p in dash["panels"]:
            t = p["targets"][0]
            frames = query(t["expr"], t.get("queryType") == "instant")
            title = p["title"]
            if p["type"] == "logs":
                lines = frames[0]["data"]["values"][2] if frames else []
                ok = len(lines) == 5 and all("→" in line and "MAL" in line for line in lines)
                got = f"{len(lines)} lines, e.g. {lines[0] if lines else ''!r}"
            elif p["type"] == "timeseries":
                got = {k: sum(v for v in vals if v) for k, vals in
                       ((",".join((fl.get("labels") or {}).values()), f["data"]["values"][i])
                        for f in frames for i, fl in enumerate(f["schema"]["fields"]) if fl.get("type") == "number")}
                ok = got == {"accepted": 15, "blocked": 11, "dropped": 1}
            else:
                got = values(frames)
                ok = got == want[title]
            failed += not ok
            report.append(f"{'ok  ' if ok else 'FAIL'} {title}: {got}")
        # The computer filter.
        blocked = next(p for p in dash["panels"] if p["title"] == "Blocked")["targets"][0]["expr"]
        got = values(query(blocked, True, "pc-2"))
        ok = got == {"": 2}
        failed += not ok
        report.append(f"{'ok  ' if ok else 'FAIL'} Blocked, computer pc-2: {got}")
        if not failed or attempt == 19:
            break
        time.sleep(3)
    print("\n".join(report))
    sys.exit(1 if failed else 0)


main()
