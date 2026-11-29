"""Writes sample Portmaster connection events (JSON lines, now) to stdout."""
import json, time
now = time.time()
def ev(i, host, app, verdict, reason="", domain="", lists=None, direction="outbound", ip="", port=443):
    e = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 60 + i)), "host": host, "id": f"e{i}",
         "verdict": verdict, "direction": direction, "type": "ip", "app": app, "protocol": 6}
    if reason: e["reason"] = reason
    if domain: e["domain"] = domain
    if lists: e["filterLists"] = lists
    if ip: e["remoteIP"] = ip; e["remotePort"] = port
    return e
out, i = [], 0
def add(n, *a, **k):
    global i
    for _ in range(n):
        out.append(ev(i, *a, **k)); i += 1
add(5, "pc-1", "Firefox", "accepted", domain="example.org.", ip="192.0.2.1")
add(4, "pc-1", "Curl", "blocked", "outgoing connections blocked", "example.net.", ip="192.0.2.2")
add(3, "pc-1", "Firefox", "blocked", "doubleclick.net. in activated lists TRAC", "doubleclick.net.", ["TRAC"])
add(2, "pc-2", "Updater", "blocked", "evil.example. in activated lists MAL", "evil.example.", ["MAL"])
add(1, "pc-2", "Sshd", "dropped", "inbound connections blocked", direction="inbound", ip="198.51.100.7", port=22)
for line in out:
    print(json.dumps(line, separators=(",", ":")))
