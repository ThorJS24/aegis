"""Organisation profile, recommended technical design and privacy principles: the three views the brief asks a framework to show.

Everything here is computed from the live database (assets, vendors, records of processing, control levels) plus a small amount of fixed content
(the reference architecture, the principles). Nothing is invented per request: a control's level comes from the same `answers` that drive the scores.
"""
import time

from . import db, engine, kb, network

# What each kind of organisation typically runs, who uses it and what it must protect. Used to describe the organisation and as a fallback
# when the asset inventory is still empty (the page says which it is showing).
KIND = {
    "college": {
        "users": [("Students", "Learners who sign in to the LMS, pay fees and use campus Wi-Fi", "external-facing"),
                  ("Faculty", "Teaching staff who handle marks, attendance and course material", "internal"),
                  ("Administrative staff", "Admissions, accounts and examination office", "internal"),
                  ("Parents / guardians", "Receive results and fee notices, give consent for minors", "external-facing"),
                  ("IT team and vendors", "Administer systems; vendors support the LMS, ERP and cameras", "privileged")],
        "systems": ["Learning management system (cloud)", "ERP: admissions, accounts, examinations", "Staff and student e-mail (cloud)", "Online fee payment through a gateway",
                    "Campus Wi-Fi and lab computers", "CCTV cameras and smart-campus sensors", "Public website"],
        "data": ["Student identity and contact details", "Marks and attendance", "Fee and payment records", "Staff HR records", "Data about under-18 students"],
        "fallback": [("Student information database", "data", 5, 3), ("ERP / LMS application", "app", 4, 2), ("Cloud LMS and e-mail", "cloud", 4, 2), ("Online fee payment page", "app", 5, 3),
                     ("Campus CCTV and sensors", "iot", 3, 1), ("Core network and firewall", "server", 5, 1)],
    },
    "retailer": {
        "users": [("Customers", "Shoppers who create accounts, order and pay online", "external-facing"),
                  ("Store and warehouse staff", "Process orders, stock and returns", "internal"),
                  ("Customer-support staff", "Handle e-mail, refunds and account queries", "internal"),
                  ("Delivery and payment partners", "Courier and payment gateway integrations", "external-facing"),
                  ("IT team and vendors", "Run the shop platform, hosting and POS", "privileged")],
        "systems": ["Web shop and customer accounts", "Payment gateway integration", "Order and inventory system", "Point-of-sale terminals", "Warehouse sensors and scanners",
                    "Business e-mail (cloud)", "Cloud hosting and backups"],
        "data": ["Customer names, addresses and phone numbers", "Order history", "Tokenised payment references (no full card numbers)", "Supplier and staff records"],
        "fallback": [("Customer and order database", "data", 5, 3), ("Web shop application", "app", 5, 2), ("Payment gateway integration", "app", 5, 3), ("Cloud hosting and backups", "cloud", 4, 2),
                     ("POS terminals and warehouse sensors", "iot", 3, 1), ("Business e-mail", "cloud", 3, 2)],
    },
    "clinic": {
        "users": [("Patients", "Book appointments, receive reports and use tele-consultation", "external-facing"),
                  ("Doctors and nurses", "Read and write clinical records", "internal"),
                  ("Front-desk and billing staff", "Registration, insurance and payment", "internal"),
                  ("Laboratory and pharmacy", "Receive orders and return results", "internal"),
                  ("IT team and vendors", "Support the records system and connected medical devices", "privileged")],
        "systems": ["Electronic health records", "Appointment booking and tele-consultation", "Connected medical devices and monitors", "Laboratory system", "Billing and insurance claims",
                    "Staff e-mail (cloud)", "Cloud backups"],
        "data": ["Patient identity and contact details", "Diagnoses, prescriptions and test results", "Insurance and billing records", "Staff records"],
        "fallback": [("Electronic health records", "data", 5, 3), ("Tele-consultation platform", "app", 4, 3), ("Connected medical devices", "iot", 5, 2), ("Cloud backups", "cloud", 4, 3),
                     ("Billing and claims system", "app", 4, 3), ("Core network and firewall", "server", 5, 1)],
    },
}

DATA_CLASS = {0: "Public", 1: "Internal", 2: "Confidential", 3: "Restricted / personal"}


def profile(conn, org: dict) -> dict:
    spec = KIND[org["kind"]]
    prof = kb.PROFILES[org["kind"]]
    assets = db.rows(conn, "SELECT * FROM assets WHERE deleted IS NULL ORDER BY criticality DESC, name")
    from_inventory = bool(assets)
    if not assets:
        assets = [{"id": None, "name": n, "kind": k, "criticality": c, "data_class": d, "owner": "", "note": "Typical for this kind of organisation. Add your own on the Assets page."} for n, k, c, d in spec["fallback"]]
    users = db.rows(conn, "SELECT role, COUNT(*) n FROM users GROUP BY role")
    vendors = db.rows(conn, "SELECT name, service, criticality, personal_data FROM vendors WHERE deleted IS NULL ORDER BY criticality DESC")
    ropa = db.rows(conn, "SELECT name, categories, principals FROM ropa")
    by_kind = {}
    for a in assets:
        by_kind.setdefault(a["kind"], []).append(a)
    crown = [a for a in assets if a["criticality"] >= 4 or a["data_class"] >= 3][:8]
    return {
        "org": {"name": org["name"], "kind": org["kind"], "label": prof["label"], "size": org["size"], "blurb": prof["blurb"]},
        "tags": [{"key": t, "label": kb.TAGS[t]} for t in org["tags"] if t in kb.TAGS],
        "users": [{"group": g, "role": r, "reach": z} for g, r, z in spec["users"]],
        "accounts": {r["role"]: r["n"] for r in users},
        "systems": spec["systems"], "data": spec["data"],
        "assets": assets, "asset_kinds": engine.ASSET_KINDS, "by_kind": {k: len(v) for k, v in by_kind.items()} if from_inventory else {},
        "from_inventory": from_inventory, "crown": crown, "data_classes": DATA_CLASS,
        "vendors": vendors, "processing_records": len(ropa),
        "third_parties": sum(1 for v in vendors if v["personal_data"]),
    }


# ----------------------------------------------------------------------------------------------- technical design
# Every zone is sized to its own content, not guessed: 18px from a zone's top to its first box, 18px between one zone and
# the next, 18px from the last box to the zone's bottom, and 14px between boxes sharing a zone. A zone drawn taller than
# that leaves a visible empty band inside its dashed border, which is the bug this spacing is written out to avoid.
ZONES = [  # id, label, x, y, w, h, tone
    ("internet", "Internet", 10, 215, 100, 110, "neutral"),
    ("gate", "Edge", 112, 215, 142, 110, "neutral"),
    ("cloud", "Cloud services (SaaS / IaaS)", 150, 8, 560, 84, "brand"),
    ("dmz", "DMZ: public-facing", 270, 118, 190, 202, "med"),
    ("servers", "Server zone: private", 490, 118, 200, 142, "low"),
    ("corp", "Corporate / user LAN", 270, 338, 190, 142, "accent"),
    ("iot", "IoT / OT zone: isolated", 490, 278, 200, 82, "high"),
    ("guest", "Guest Wi-Fi", 270, 498, 190, 82, "neutral"),
    ("mgmt", "Monitoring and management", 722, 118, 240, 262, "crit"),
]


def _nodes(kind: str) -> list:
    db_label = {"college": "Student database", "retailer": "Customer and order database", "clinic": "Patient records database"}[kind]
    app_label = {"college": "ERP / LMS application", "retailer": "Shop back-end and orders", "clinic": "Clinical records application"}[kind]
    web_label = {"college": "Public website + WAF", "retailer": "Web shop + WAF", "clinic": "Patient portal + WAF"}[kind]
    iot_label = {"college": "Cameras and sensors", "retailer": "POS and warehouse sensors", "clinic": "Connected medical devices"}[kind]
    saas_label = {"college": "Cloud LMS and e-mail", "retailer": "Cloud hosting and e-mail", "clinic": "Cloud backups and e-mail"}[kind]
    pay_label = {"college": "Hosted fee-payment page", "retailer": "Hosted payment gateway", "clinic": "Hosted billing gateway"}[kind]
    # id, label, kind (icon), zone, x, y, controls. Every node is 160 x 46 except the Internet (84 wide) and the firewall (130 wide).
    # Boxes sharing a zone start 18px below its top and sit 14px apart, which is also what lines up web/app/ids, and mail/db/siem, on the same rows.
    return [
        ("net", "Internet users and attackers", "internet", "internet", 14, 240, []),
        ("saas", saas_label, "cloud", "cloud", 170, 36, ["CLD-01", "CLD-02", "CLD-03", "CLD-05"]),
        ("pay", pay_label, "payment", "cloud", 340, 36, ["ECO-01", "ECO-02"]),
        ("cbak", "Immutable cloud backup", "backup", "cloud", 510, 36, ["CLD-04"]),
        ("fw", "Next-generation firewall", "firewall", "gate", 118, 240, ["NET-01", "NET-02"]),
        ("web", web_label, "web", "dmz", 290, 136, ["NET-05", "ECO-02", "ECO-03"]),
        ("mail", "Mail gateway", "mail", "dmz", 290, 196, ["EML-01", "EML-02", "EML-04"]),
        ("vpn", "VPN with MFA", "vpn", "dmz", 290, 256, ["NET-03", "ACC-01"]),
        ("app", app_label, "server", "servers", 510, 136, ["ACC-02", "ACC-06", "ECO-05"]),
        ("db", db_label, "database", "servers", 510, 196, ["CLD-02", "PRV-04", "PRV-07"]),
        ("pc", "Staff and lab PCs", "endpoint", "corp", 290, 356, ["ACC-03", "ACC-06", "EML-03"]),
        ("wifi", "Wi-Fi (802.1X)", "wifi", "corp", 290, 416, ["NET-04"]),
        ("iot", iot_label, "iot", "iot", 510, 296, ["IOT-01", "IOT-02", "IOT-03", "IOT-04", "IOT-05"]),
        ("gw", "Guest Wi-Fi (internet only)", "wifi", "guest", 290, 516, ["NET-04"]),
        ("ids", "IDS sensor (mirror port)", "ids", "mgmt", 742, 136, ["DET-02"]),
        ("siem", "SIEM and log collector", "siem", "mgmt", 742, 196, ["DET-01", "DET-03", "DET-04"]),
        ("bast", "Jump host (MFA, logged)", "bastion", "mgmt", 742, 256, ["ACC-05"]),
        ("lbak", "Local immutable backup", "backup", "mgmt", 742, 316, ["CLD-04"]),
    ]


def _edges() -> list:
    """Numbered flows. `path` is the drawn route in diagram coordinates (routed through the gaps between zones so no line crosses a box); `label` is the full rule shown in the table.
    x=259 and x=712/698/476/972 are dedicated empty lanes between columns of zones, never inside one, so a line passing through never reads as touching a zone it has nothing to do with."""
    return [
        ("net", "fw", "All inbound traffic reaches the firewall first", "plain", [(98, 263), (118, 263)]),
        ("net", "saas", "Users sign in to cloud services directly, with MFA enforced by the provider", "plain", [(56, 240), (56, 59), (170, 59)]),
        ("fw", "web", "TCP 443 to the public site, through the WAF", "allow", [(248, 263), (259, 263), (259, 159), (290, 159)]),
        ("fw", "mail", "TCP 25 and 465 to the mail gateway only", "allow", [(248, 263), (259, 263), (259, 219), (290, 219)]),
        ("fw", "vpn", "UDP 1194 for staff working remotely", "allow", [(248, 263), (259, 263), (259, 279), (290, 279)]),
        ("fw", "pc", "Outbound web only, through the filtering proxy; nothing inbound", "allow", [(248, 263), (259, 263), (259, 379), (290, 379)]),
        ("fw", "gw", "Guests get the internet and nothing else", "allow", [(248, 263), (259, 263), (259, 539), (290, 539)]),
        ("fw", "iot", "Devices may reach their vendor cloud addresses only (allow-list)", "allow", [(248, 263), (259, 263), (259, 329), (476, 329), (476, 319), (510, 319)]),
        ("web", "app", "TCP 443: web tier to application tier", "allow", [(450, 159), (510, 159)]),
        ("app", "db", "Database port, from the application server only", "allow", [(590, 182), (590, 196)]),
        ("web", "pay", "Card details go to the hosted payment page, never to our servers", "plain", [(420, 136), (420, 82)]),
        ("fw", "ids", "Mirrored traffic and firewall logs go to the sensor and the SIEM", "tap", [(183, 240), (183, 105), (842, 105), (842, 136)]),
        ("ids", "siem", "Alerts go to the SIEM for triage and correlation", "tap", [(842, 182), (842, 196)]),
        ("vpn", "bast", "Administrators reach servers only through the MFA jump host", "allow", [(450, 279), (470, 279), (470, 269), (712, 269), (712, 279), (742, 279)]),
        ("bast", "app", "SSH / RDP to servers, from the jump host only, all sessions logged", "allow", [(742, 279), (712, 279), (712, 159), (670, 159)]),
        ("db", "lbak", "Nightly encrypted backup to immutable storage", "allow", [(670, 219), (698, 219), (698, 339), (742, 339)]),
        ("lbak", "cbak", "Off-site copy to cloud storage the servers cannot delete", "allow", [(942, 339), (972, 339), (972, 59), (670, 59)]),
    ]


THREATS = {  # what each layer defends against, in plain words, linked to risk ids so the page can show live residual scores
    "firewall": "Direct attack on internal systems, lateral movement, exposed admin ports",
    "web": "Injection, brute force, DDoS on the public site",
    "mail": "Phishing, spoofed sender, malware attachments, data leaving by e-mail",
    "vpn": "Stolen passwords used for remote access",
    "server": "Unpatched applications, over-broad access",
    "database": "Data theft, accidental exposure, data kept longer than needed",
    "endpoint": "Malware, weak passwords, unpatched devices",
    "wifi": "Rogue access points, guests reaching internal systems",
    "iot": "Default passwords, unsigned firmware, devices used as a way in",
    "ids": "Attacks that get past the firewall",
    "siem": "Attacks nobody noticed; no evidence after an incident",
    "bastion": "Misuse of administrator accounts",
    "backup": "Ransomware, accidental deletion, provider outage",
    "cloud": "Misconfigured storage, weak provider terms, account takeover",
    "payment": "Card data stored on our own systems; card-testing fraud",
    "internet": "",
}


def design(conn, org: dict) -> dict:
    levels = engine.get_levels(conn)
    risks = {r["id"]: r for r in engine.risk_rows(conn, org["tags"], levels)}
    nodes = []
    for nid, label, ico, zone, x, y, ctrls in _nodes(org["kind"]):
        linked = [r for r in risks.values() if set(r["controls"]) & set(ctrls)]
        nodes.append({"id": nid, "label": label, "icon": ico, "zone": zone, "x": x, "y": y, "threats": THREATS.get(ico, ""),
                      "controls": [{"id": c, "title": kb.CONTROL_INDEX[c]["title"], "level": levels.get(c, 0)} for c in ctrls],
                      "level": round(sum(levels.get(c, 0) for c in ctrls) / len(ctrls), 1) if ctrls else None,
                      "risks": [{"id": r["id"], "title": r["title"], "residual": r["residual"], "band": r["band"]} for r in sorted(linked, key=lambda r: -r["residual"])[:3]]})
    rec = network.recommended([])
    covered = {c for n in nodes for c in (x["id"] for x in n["controls"])}
    return {
        "zones": [{"id": i, "label": l, "x": x, "y": y, "w": w, "h": h, "tone": t} for i, l, x, y, w, h, t in ZONES],
        "nodes": nodes, "edges": [{"n": i + 1, "src": s, "dst": d, "label": l, "style": st, "path": p} for i, (s, d, l, st, p) in enumerate(_edges())],
        "rules": rec["rules"], "sensors": rec["sensors"],
        "layers": layers(levels),
        "covered_controls": len(covered), "applicable_controls": len(engine.applicable_control_ids(org["tags"])),
    }


def layers(levels: dict) -> list:
    """The design grouped the way the brief names it: cloud, IoT, network, firewall, intrusion detection."""
    spec = [
        ("Cloud security", "Ch. 7", "cloud", ["CLD-01", "CLD-02", "CLD-03", "CLD-04", "CLD-05"],
         "Choose providers with audited security, encrypt data in storage and in transit, scan cloud settings for mistakes, keep a tested backup the provider cannot delete, and write security duties into every vendor contract."),
        ("IoT security", "Ch. 10", "iot", ["IOT-01", "IOT-02", "IOT-03", "IOT-04", "IOT-05"],
         "Keep a list of every device with its own password, install only signed firmware, put devices in their own zone that can reach nothing internal, authenticate what they send, and retire devices that can no longer be updated."),
        ("Network protection", "Ch. 12", "network", ["NET-01", "NET-03", "NET-04", "NET-05"],
         "Split the network into zones, publish only what must be public through a DMZ, reach the inside through a VPN with a second factor, secure Wi-Fi with per-user sign-in, and shield public sites from floods and common web attacks."),
        ("Firewall design", "Ch. 16", "network", ["NET-01", "NET-02"],
         "Default-deny between zones: a flow is blocked unless a rule below allows it. Review the rules every quarter and remove any that allow all traffic."),
        ("Intrusion detection and monitoring", "Ch. 15", "intrusion", ["DET-01", "DET-02", "DET-03", "DET-04", "DET-05", "DET-06"],
         "Collect logs from every system with synchronised clocks, watch the firewall's mirror port with a sensor, send everything to one SIEM, triage alerts against a written plan, test for weaknesses and report incidents to CERT-In within six hours."),
    ]
    out = []
    for title, ch, dom, ids, text in spec:
        out.append({"title": title, "chapter": ch, "domain": dom, "text": text,
                    "controls": [{"id": c, "title": kb.CONTROL_INDEX[c]["title"], "level": levels.get(c, 0), "type": kb.CONTROL_INDEX[c]["type"]} for c in ids]})
    return out


# ----------------------------------------------------------------------------------------------- privacy principles
ROLES = [  # role, duty, who in this tool
    ("Top management (Data Fiduciary)", "Legally answerable for how personal data is handled. Approves the privacy policy, appoints the roles below and funds the controls.", "GOV-05"),
    ("Privacy officer / grievance contact", "Keeps the record of processing, answers people's requests within the deadline, runs breach notification, publishes the contact.", "PRV-08"),
    ("Security lead", "Chooses and runs the safeguards: access, encryption, monitoring, backups. Reports security incidents to CERT-In.", "GOV-05"),
    ("Department data owners", "Decide what data their team collects and why, keep it accurate, and delete it when the purpose ends.", "PRV-01"),
    ("All staff and students with access", "Follow the acceptable-use and privacy policies, complete training and report incidents at once.", "GOV-04"),
    ("Processors and vendors", "Handle data only on written instructions, apply equal safeguards and tell the organisation about any breach.", "CLD-05"),
]

PRINCIPLES = [
    # key, name, source, plain statement, how we apply it (procedure), controls, laws, owner
    ("notice", "Notice and transparency", "DPDP Act s.5; SPDI Rule 5", "People are told, before or when their data is collected, what is collected, why, and how to withdraw consent or complain.",
     ["Write the notice in plain language, itemised by purpose.", "Show it at every collection point (admission form, sign-up page, registration desk).", "Offer the notice in English and the local language."], ["PRV-02", "PRV-08"], ["DPDP-S5-6"], "Privacy officer"),
    ("consent", "Lawful basis and consent", "DPDP Act s.4, s.6", "Data is processed only with free, specific, informed consent, or under a listed lawful use. Consent can be withdrawn as easily as it was given.",
     ["Record the lawful basis for every processing activity.", "Store each consent with time, purpose and notice version.", "Stop processing within the stated time after withdrawal."], ["PRV-01", "PRV-02"], ["DPDP-S5-6"], "Privacy officer"),
    ("purpose", "Purpose limitation", "DPDP Act s.5, s.6; OECD principle 3", "Data collected for one purpose is not quietly used for another. A new purpose needs a new notice and consent.",
     ["Each record of processing names one purpose.", "Reviewing a new use of existing data goes through the privacy officer.", "Staff may open personal data only for their job."], ["PRV-01", "ACC-02"], ["DPDP-S5-6"], "Department data owners"),
    ("minimisation", "Data minimisation", "DPDP Act s.6(1); GDPR Art. 5(1)(c)", "Only the data needed for the stated purpose is collected. Card numbers are not stored when a gateway can hold them.",
     ["Challenge every form field: what is it used for?", "Use a hosted payment page and keep only a token.", "Mask or replace real data in test systems."], ["PRV-07", "ECO-01"], ["PCI-DSS"], "Department data owners"),
    ("accuracy", "Accuracy and correction", "DPDP Act s.8(3), s.12", "Data that affects a decision about a person is complete and correct. People can correct what is wrong.",
     ["Provide a self-service or form-based correction route.", "Correct records within the same deadline as other requests.", "Tell processors about corrections."], ["PRV-03"], ["DPDP-S11-13"], "Privacy officer"),
    ("retention", "Storage limitation and erasure", "DPDP Act s.8(7)", "Data is kept only while the purpose lasts or the law requires. It is then erased everywhere, including processors.",
     ["Set a retention period for each record type.", "Run a scheduled deletion and keep proof of it.", "Keep audit and CERT-In logs for the legal period (180 days), then delete."], ["PRV-04"], ["DPDP-S8-7", "CERTIN-LOGS"], "Department data owners"),
    ("security", "Security safeguards", "DPDP Act s.8(5); SPDI Rule 8; IT Act s.43A", "Reasonable technical and organisational safeguards protect data from loss, misuse and unauthorised access.",
     ["Apply the controls in this framework: access control, encryption, monitoring, backups.", "Test the safeguards (vulnerability scans, drills) and fix findings.", "Record the safeguards as evidence for auditors."], ["ACC-01", "ACC-02", "CLD-02", "DET-02", "DET-05"], ["DPDP-S8-5", "SPDI-R8", "ITA-S43"], "Security lead"),
    ("breach", "Breach notification", "DPDP Act s.8(6); CERT-In Directions 2022", "A personal data breach is reported to the Data Protection Board and to each affected person, and a cyber incident to CERT-In within six hours.",
     ["Follow the Personal Data Breach procedure in this tool.", "Start the CERT-In six-hour clock when an incident is opened.", "Send the prepared notice to affected people."], ["PRV-06", "DET-04", "DET-06"], ["DPDP-S8-6", "CERTIN-6H"], "Privacy officer"),
    ("rights", "Rights of data principals", "DPDP Act s.11-14", "People can ask what data is held, have it corrected or erased, nominate someone to act for them and complain, and get an answer in time.",
     ["Log each request with the date received and the deadline.", "Verify identity before disclosing anything.", "Escalate to the grievance contact when the person is not satisfied."], ["PRV-03", "PRV-08"], ["DPDP-S11-13"], "Privacy officer"),
    ("children", "Children's data", "DPDP Act s.9", "For anyone under 18, a parent or guardian gives verifiable consent, and tracking or targeted advertising is not allowed.",
     ["Identify processing that involves minors.", "Verify the guardian before collecting data.", "Switch off tracking and behavioural monitoring for minors."], ["PRV-05"], ["DPDP-S9"], "Privacy officer"),
    ("third", "Sharing, processors and transfers", "DPDP Act s.8(2), s.16; SPDI Rule 7", "Data is shared only under a written contract with equal safeguards. The organisation stays responsible for what its processors do.",
     ["Register every vendor that touches personal data and review it yearly.", "Require breach notification and deletion clauses.", "Record cross-border transfers and check they are allowed."], ["CLD-05", "CLD-01", "PRV-01"], ["DPDP-S8-5", "SPDI-R4-5"], "Security lead"),
    ("accountability", "Accountability and governance", "DPDP Act s.8(1); ISO/IEC 27701", "The organisation can show what it does: named roles, written policies, training, records and regular reviews.",
     ["Name the roles above and publish contacts.", "Have every user acknowledge the privacy policy each version.", "Report privacy metrics to management twice a year."], ["GOV-01", "GOV-04", "GOV-05", "GOV-06"], [], "Top management"),
]

LIFECYCLE = [  # stage, rule, procedure steps
    ("Collect", "Only what the notice says, only with a lawful basis.", ["Check the notice and consent exist.", "Collect the minimum fields.", "Record it in the processing records."]),
    ("Use", "Only for the stated purpose, only by people who need it.", ["Grant access by role.", "Log access to sensitive records.", "Review a new use before starting it."]),
    ("Store", "Encrypted, backed up and in a known place.", ["Encrypt at rest and in transit.", "Keep data in the registered system only (no copies on personal devices).", "Test the backup restore."]),
    ("Share", "Only under contract, only the needed part.", ["Check the vendor register.", "Send through approved, encrypted channels.", "Log the disclosure."]),
    ("Retain and delete", "Delete when the purpose or legal period ends.", ["Apply the retention schedule.", "Erase from live systems, backups on rotation and processors.", "Keep proof of deletion."]),
    ("Respond", "Answer people and the regulator on time.", ["Log the request or breach.", "Follow the matching procedure and deadline.", "Close with a written outcome."]),
]


def privacy(conn, org: dict) -> dict:
    levels = engine.get_levels(conn)
    laws = {x["id"]: x for x in kb.LAWS}
    ropa = db.rows(conn, "SELECT name, purpose, retention, owner, children, cross_border FROM ropa")
    dsr = db.rows(conn, "SELECT status, due FROM dsr")
    now = time.time()
    live = {
        "notice": None, "consent": f"{sum(1 for r in ropa if r['purpose'])} of {len(ropa)} processing records state a purpose" if ropa else "no processing records yet",
        "purpose": f"{sum(1 for r in ropa if r['purpose'].strip())} of {len(ropa)} records name a purpose" if ropa else "no processing records yet",
        "retention": f"{sum(1 for r in ropa if r['retention'].strip())} of {len(ropa)} records have a retention period" if ropa else "no processing records yet",
        "rights": f"{sum(1 for r in dsr if r['status'] in ('open', 'verifying') and r['due'] < now)} overdue of {len(dsr)} requests" if dsr else "no requests logged",
        "children": f"{sum(1 for r in ropa if r['children'])} processing activities involve children" if ropa else None,
        "third": f"{sum(1 for r in ropa if r['cross_border'])} cross-border transfers recorded" if ropa else None,
    }
    out = []
    for key, name, source, statement, steps, ctrls, law_ids, owner in PRINCIPLES:
        eff = [levels.get(c, 0) for c in ctrls]
        coverage = sum(eff) / (4 * len(eff))
        applicable = key != "children" or "children_data" in org["tags"]
        out.append({"key": key, "name": name, "source": source, "statement": statement, "steps": steps, "owner": owner,
                    "controls": [{"id": c, "title": kb.CONTROL_INDEX[c]["title"], "level": levels.get(c, 0)} for c in ctrls],
                    "laws": [{"id": i, "law": laws[i]["law"], "ref": laws[i]["ref"]} for i in law_ids if i in laws],
                    "coverage": round(coverage, 2), "status": "met" if coverage >= 0.75 else "partial" if coverage >= 0.4 else "gap",
                    "applicable": applicable, "live": live.get(key)})
    roles = [{"role": r, "duty": d, "control": c, "title": kb.CONTROL_INDEX[c]["title"], "level": levels.get(c, 0)} for r, d, c in ROLES]
    shown = [p for p in out if p["applicable"]]
    return {"principles": out, "roles": roles, "lifecycle": [{"stage": s, "rule": r, "steps": st} for s, r, st in LIFECYCLE],
            "summary": {"met": sum(1 for p in shown if p["status"] == "met"), "partial": sum(1 for p in shown if p["status"] == "partial"), "gap": sum(1 for p in shown if p["status"] == "gap"), "total": len(shown)}}
