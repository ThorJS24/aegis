"""Network map: a small topology model plus rule-based analysis of the major security requirements (book ch. 12 and 15).

Nodes live in zones; edges are connections. Analysis finds exposure paths from the internet, flat networks, IoT-to-internal links,
missing firewalls and detection sensors, and risky ports, then recommends zones, default-deny rules and sensor placement.
"""
from collections import deque

ZONES = {
    "internet": "Internet", "dmz": "DMZ", "corp": "Corporate LAN", "servers": "Server zone", "iot": "IoT VLAN",
    "guest": "Guest Wi-Fi", "cloud": "Cloud / SaaS", "mgmt": "Management",
}
KINDS = {"internet": "Internet", "firewall": "Firewall", "router": "Router / switch", "server": "Server", "database": "Database", "web": "Public web server",
         "mail": "Mail gateway", "wifi": "Wi-Fi access point", "iot": "IoT devices", "endpoint": "Staff / lab PCs", "cloud": "Cloud service", "ids": "IDS / IPS sensor",
         "vpn": "VPN / remote access", "payment": "Payment gateway"}
RISKY_PORTS = {22: "SSH", 23: "Telnet", 135: "RPC", 139: "NetBIOS", 445: "SMB", 1433: "SQL Server", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC"}
INTERNAL = {"corp", "servers", "iot", "mgmt"}

# nodes: id, label, kind, zone, x, y ; edges: src, dst, proto, port
# What each finding costs, by severity. The score is 100 minus the costs of everything found, never below 0.
PENALTY = {"critical": 30, "high": 15, "medium": 7, "low": 3}
SCORE_METHOD = "Start at 100. Subtract 30 for each critical finding, 15 for each high, 7 for each medium and 3 for each low. The score never goes below 0. It is a simple tally to show direction, not a measured probability of being breached."

TEMPLATES = {
    "flat": {  # a typical small-organisation starting point, deliberately weak so the analysis has something to say
        "nodes": [("net", "Internet", "internet", "internet", 0, 160), ("fw", "Edge firewall", "firewall", "corp", 220, 160), ("web", "Public website", "web", "corp", 460, 20),
                  ("sw", "Core switch", "router", "corp", 460, 160), ("erp", "ERP / LMS server", "server", "corp", 700, 80), ("db", "Student database", "database", "corp", 700, 200),
                  ("pc", "Staff and lab PCs", "endpoint", "corp", 460, 320), ("cam", "Campus cameras", "iot", "corp", 700, 320), ("wifi", "Campus Wi-Fi", "wifi", "corp", 220, 320),
                  ("saas", "Cloud LMS / mail", "cloud", "cloud", 220, 20)],
        "edges": [("net", "fw", "any", 0), ("fw", "sw", "any", 0), ("sw", "web", "tcp", 443), ("sw", "erp", "tcp", 443), ("erp", "db", "tcp", 3306), ("sw", "pc", "any", 0),
                  ("sw", "cam", "any", 0), ("wifi", "sw", "any", 0), ("pc", "saas", "tcp", 443), ("net", "web", "tcp", 3389)],
    },
    "segmented": {  # the recommended target
        "nodes": [("net", "Internet", "internet", "internet", 0, 200), ("fw", "Zone firewall", "firewall", "mgmt", 220, 200), ("vpn", "VPN / remote access (MFA)", "vpn", "dmz", 220, 20),
                  ("web", "Public website + WAF", "web", "dmz", 460, 40), ("mailgw", "Mail gateway", "mail", "dmz", 460, 150), ("erp", "ERP / LMS server", "server", "servers", 700, 60),
                  ("db", "Student database", "database", "servers", 700, 180), ("pc", "Staff and lab PCs", "endpoint", "corp", 460, 300), ("cam", "Campus cameras", "iot", "iot", 700, 320),
                  ("wifi", "Campus Wi-Fi (802.1X)", "wifi", "corp", 220, 320), ("gwifi", "Guest Wi-Fi", "wifi", "guest", 220, 440), ("ids", "IDS sensor", "ids", "mgmt", 460, 440),
                  ("saas", "Cloud LMS / mail", "cloud", "cloud", 0, 60)],
        "edges": [("net", "fw", "any", 0), ("fw", "web", "tcp", 443), ("fw", "mailgw", "tcp", 25), ("fw", "vpn", "udp", 1194), ("vpn", "fw", "any", 0), ("fw", "erp", "tcp", 443),
                  ("web", "erp", "tcp", 443), ("erp", "db", "tcp", 3306), ("fw", "pc", "any", 0), ("fw", "cam", "tcp", 554), ("wifi", "fw", "any", 0), ("gwifi", "fw", "tcp", 443),
                  ("fw", "ids", "any", 0), ("pc", "saas", "tcp", 443)],
    },
}


def template(name: str):
    t = TEMPLATES[name]
    nodes = [{"id": i, "label": l, "kind": k, "zone": z, "x": x, "y": y} for i, l, k, z, x, y in t["nodes"]]
    edges = [{"id": f"{s}-{d}-{n}", "src": s, "dst": d, "proto": p, "port": port} for n, (s, d, p, port) in enumerate(t["edges"])]
    return nodes, edges


def _reach_without_firewall(nodes, edges, start):
    """Nodes reachable from `start` over edges (treated as bidirectional links) without passing through a firewall node."""
    kind = {n["id"]: n["kind"] for n in nodes}
    adj: dict = {}
    for e in edges:
        adj.setdefault(e["src"], set()).add(e["dst"])
        adj.setdefault(e["dst"], set()).add(e["src"])
    seen, q = {start}, deque([start])
    while q:
        cur = q.popleft()
        for nxt in adj.get(cur, ()):
            if nxt in seen or kind.get(nxt) == "firewall":
                continue
            seen.add(nxt)
            q.append(nxt)
    return seen


def analyse(nodes: list, edges: list, tags: list, patched=frozenset()) -> dict:
    by = {n["id"]: n for n in nodes}
    findings = []

    def add(sev, title, why, fix, controls, nodes_=(), risks=()):
        findings.append({"severity": sev, "title": title, "why": why, "fix": fix, "controls": list(controls), "nodes": list(nodes_), "risks": list(risks), "points": PENALTY[sev]})

    fws = [n for n in nodes if n["kind"] == "firewall"]
    inet = [n for n in nodes if n["kind"] == "internet"]
    if not fws:
        add("critical", "No firewall on the map", "Nothing filters traffic between the internet and your systems.", "Place a default-deny firewall at the edge and between zones.", ["NET-02", "NET-01"], [], ["RSK-NET-02"])
    for i in inet:
        exposed = _reach_without_firewall(nodes, edges, i["id"]) - {i["id"]}
        hit = [by[x] for x in exposed if by[x]["kind"] not in ("cloud", "internet")]
        if hit:
            add("critical", "Internet reaches internal systems without a firewall in the path", "Reachable without crossing a firewall: " + ", ".join(h["label"] for h in hit[:6]) + ".",
                "Route every internet-facing connection through the firewall and expose only what must be public.", ["NET-02", "NET-01"], [h["id"] for h in hit], ["RSK-NET-02", "RSK-NET-01"])
    for e in edges:
        s, d = by.get(e["src"]), by.get(e["dst"])
        if not s or not d:
            continue
        if e["port"] in RISKY_PORTS and (s["kind"] == "internet" or d["kind"] == "internet"):
            add("critical", f"{RISKY_PORTS[e['port']]} (port {e['port']}) exposed to the internet", f"{s['label']} to {d['label']} allows {e['proto'].upper()} {e['port']}.",
                "Close the port. Offer remote administration only through the VPN with MFA.", ["NET-03", "ACC-01"], [s["id"], d["id"]], ["RSK-NET-05"])
    for n in nodes:
        if n["kind"] == "web" and n["zone"] != "dmz":
            add("high", "Public web server is not in a DMZ", f"{n['label']} is in the {ZONES.get(n['zone'], n['zone'])}, so a compromise lands inside the network.",
                "Move internet-facing services into a DMZ separated from internal zones by the firewall.", ["NET-01"], [n["id"]], ["RSK-NET-01", "RSK-ECO-02"])
    iot = [n for n in nodes if n["kind"] == "iot"]
    for n in iot:
        if n["zone"] != "iot":
            add("high", "IoT devices share a zone with other systems", f"{n['label']} sits in the {ZONES.get(n['zone'], n['zone'])}. A hijacked camera or sensor could pivot to servers.",
                "Put IoT on its own VLAN and allow only the outbound destinations it needs.", ["IOT-03", "NET-01"], [n["id"]], ["RSK-IOT-05", "RSK-IOT-01"])
    servers = [n for n in nodes if n["kind"] in ("server", "database")]
    ends = [n for n in nodes if n["kind"] == "endpoint"]
    if servers and ends and {s["zone"] for s in servers} & {e["zone"] for e in ends}:
        add("high", "Servers and user PCs are in the same zone (flat network)", "One infected PC can reach every server.", "Create a separate server zone and permit only required flows from user networks.", ["NET-01"],
            [n["id"] for n in servers + ends], ["RSK-NET-01"])
    guest = [n for n in nodes if n["zone"] == "guest"]
    for g in guest:
        for e in edges:
            other = by.get(e["dst"] if e["src"] == g["id"] else e["src"] if e["dst"] == g["id"] else "")
            if other and other["zone"] in INTERNAL and other["kind"] != "firewall":
                add("high", "Guest Wi-Fi is connected to an internal zone", f"{g['label']} links to {other['label']} without a firewall.", "Isolate guest Wi-Fi so it can reach only the internet.", ["NET-04"], [g["id"], other["id"]], ["RSK-NET-04"])
    wifi = [n for n in nodes if n["kind"] == "wifi" and n["zone"] != "guest"]
    if wifi and any(n["kind"] == "wifi" for n in nodes) and "byod" in tags and not guest:
        add("medium", "No separate guest Wi-Fi", "Visitors and personal devices share the staff wireless network.", "Add an isolated guest network and use 802.1X for staff.", ["NET-04"], [w["id"] for w in wifi], ["RSK-NET-04"])
    if not any(n["kind"] == "ids" for n in nodes):
        add("medium", "No IDS / IPS sensor", "Attacks that pass the firewall would not be seen by network monitoring (book ch. 15).", "Place a sensor on a mirrored port at the firewall and in front of the server zone, and send alerts to the SIEM.", ["DET-02", "DET-01"], [], ["RSK-DET-01"])
    if "remote_access" in tags and not any(n["kind"] == "vpn" for n in nodes):
        add("medium", "Remote access without a VPN or gateway", "Remote staff reach internal systems by some other path.", "Publish internal services only through a VPN or zero-trust gateway with MFA.", ["NET-03", "ACC-01"], [], ["RSK-NET-05"])
    if "payments" in tags and not any(n["kind"] == "payment" for n in nodes) and not any(n["kind"] == "cloud" for n in nodes):
        add("low", "Payment flow not shown", "Card data should never touch your own servers; show where the hosted payment page sits.", "Use a hosted payment page and tokenisation, and add the gateway to the map.", ["ECO-01"], [], ["RSK-ECO-01"])

    # Devices that other findings already point at are assumed to run an outdated image until someone updates them (the device lab does the update).
    flagged = {i for f in findings for i in f["nodes"]}
    old = [n for n in nodes if n["id"] in flagged and n["kind"] != "internet" and n["id"] not in patched]
    if old:
        add("medium", f"{len(old)} device{'s' if len(old) > 1 else ''} may run outdated firmware", "Exposed or badly placed devices are the ones attackers reach first, and unpatched firmware is what they exploit: " + ", ".join(n["label"] for n in old[:5]) + ".",
            "Open each device in the map, review its firmware, and update it. Turn on signed images and automatic security updates.", ["ACC-06", "IOT-02"], [n["id"] for n in old], ["RSK-IOT-02"])
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: order[f["severity"]])
    raw = 100 - sum(PENALTY[f["severity"]] for f in findings)
    score = max(0, raw)
    return {"score": score, "unfloored": raw, "method": SCORE_METHOD, "penalty": PENALTY, "findings": findings, "recommended": recommended(nodes), "counts": {s: sum(1 for f in findings if f["severity"] == s) for s in order}}


def recommended(nodes: list) -> dict:
    """Default-deny zone matrix: only the listed flows are permitted."""
    rules = [("internet", "dmz", "TCP 443, 25", "Public website and mail only"), ("internet", "corp", "none", "No inbound access to staff networks"),
             ("internet", "servers", "none", "No direct access to servers"), ("dmz", "servers", "TCP 443 (and database port for the app)", "Web tier to application tier only"),
             ("corp", "servers", "TCP 443 and approved application ports", "Users reach applications, not databases or admin ports"), ("corp", "internet", "TCP 80, 443, DNS", "Outbound web with filtering"),
             ("iot", "internet", "Allow-listed destinations only", "Devices talk to their vendor cloud and nothing else"), ("iot", "corp", "none", "IoT cannot reach staff networks"), ("iot", "servers", "none", "IoT cannot reach servers"),
             ("guest", "internet", "TCP 80, 443, DNS", "Guest gets the internet only"), ("guest", "corp", "none", "Guest isolated from internal zones"), ("guest", "servers", "none", "Guest isolated from internal zones"),
             ("mgmt", "servers", "SSH / RDP from the admin jump host", "Administration only from a controlled host with MFA")]
    return {"zones": ZONES, "rules": [{"from": a, "to": b, "allow": c, "why": d} for a, b, c, d in rules],
            "sensors": ["Mirror the firewall's inside interface to an IDS sensor", "Place a second sensor in front of the server zone", "Forward sensor alerts and firewall logs to the SIEM (retain 180 days)"]}
