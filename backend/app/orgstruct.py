"""How the organisation is put together: who answers to whom, which unit owns which systems, and who holds the security roles.

Organisations differ, but the same shape recurs and is worth getting right: a governing body above a head (vice-chancellor, chief executive, medical director); units below
them led by deans, heads of department or managers; data protection and compliance often sitting with the registrar or a legal unit; IT as a unit that runs the systems; and,
for security, three lines. The first line (business and IT units) owns and operates controls, the second line (information security, data protection, risk and compliance)
sets the rules and watches, and the third line (internal audit) checks independently and reports to the governing body, not to the people it checks.

Each kind of organisation starts from a template that follows that shape, and an administrator reshapes it to the real organisation. The page then does what a chart alone cannot:
it shows who is responsible for each system on the network map, and which security roles have nobody in them.
"""
import json

from . import db

LINES = {"governance": "Governance", "executive": "Executive", "first": "First line", "second": "Second line", "third": "Third line", "": "Support"}

# (name, kind, line, description, headcount, systems, children)
COLLEGE = ("Governing council", "Governing body", "governance", "Sets the direction, approves the security policy and receives the audit committee's reports.", 0, [], [
    ("Vice-chancellor's office", "Executive", "executive", "The head of the institution. Chairs the information security steering committee and owns the final decision on risk.", 6, [], [
        ("Registrar's office", "Administration", "first", "Custodian of student and staff records, examinations and admissions. The data owner for the student information system.", 40, ["Student information system", "Examination system"], [
            ("Examinations", "Office", "first", "Question papers, results and revaluation.", 14, ["Examination system"], []),
            ("Admissions", "Office", "first", "Applications, counselling and enrolment.", 12, ["Admissions portal"], []),
            ("Legal, compliance and data protection", "Compliance", "second", "Data protection officer, legal advice, CERT-In reporting and privacy requests.", 4, [], [])]),
        ("Faculty of science and technology", "Faculty", "first", "Led by a dean. Departments teach, research and run their own labs.", 90, ["Teaching labs"], [
            ("Department of computer science", "Department", "first", "Led by a head of department. Runs the programming and network labs.", 28, ["Computer lab PCs"], []),
            ("Department of electronics", "Department", "first", "Led by a head of department. Runs the embedded and instrumentation labs.", 22, ["Lab equipment"], [])]),
        ("Faculty of arts and commerce", "Faculty", "first", "Led by a dean. Teaching departments and the language centre.", 70, [], []),
        ("IT services", "Technology", "first", "Runs the network, servers, e-mail, the learning platform and the service desk. Operates most controls.", 18, ["Network and firewall", "Servers and virtualisation", "Wi-Fi", "Backups", "Public website"], [
            ("Network and systems", "Team", "first", "Switching, firewalls, servers, backups and the data centre.", 8, ["Network and firewall", "Servers and virtualisation", "Backups"], []),
            ("Service desk", "Team", "first", "First contact for staff and students, device set-up and account resets.", 6, ["Staff and lab PCs"], [])]),
        ("Information security office", "Security", "second", "The chief information security officer's team. Sets rules, monitors, runs the SIEM and leads incident response. Reports to the head of the institution so it is not under the people it oversees.", 3, ["SIEM and sensors"], []),
        ("Finance and accounts", "Finance", "first", "Fees, payroll and procurement. Owns the payment gateway relationship.", 20, ["Fee payment gateway", "Accounts system"], []),
        ("Library and learning resources", "Services", "first", "Catalogue, digital resources and the reading rooms.", 12, ["Library system"], []),
        ("Estates, hostels and security", "Facilities", "first", "Buildings, hostels, guards, CCTV and building controls.", 45, ["CCTV and sensors", "Building controls"], [])]),
    ("Internal audit", "Audit", "third", "Independent assurance. Reports to the governing council's audit committee, not to management.", 3, [], [])])

RETAILER = ("Board of directors", "Governing body", "governance", "Sets the direction, approves risk appetite and the security policy, and receives the audit committee's reports.", 0, [], [
    ("Chief executive's office", "Executive", "executive", "Runs the business. Chairs the information security steering committee.", 5, [], [
        ("Stores and operations", "Operations", "first", "Shops, warehouses, point-of-sale and stock.", 120, ["Point-of-sale", "Warehouse system"], []),
        ("E-commerce and digital", "Digital", "first", "The online shop, the app, marketing technology and customer accounts.", 25, ["Online shop", "Customer accounts"], []),
        ("Merchandising and supply chain", "Supply chain", "first", "Buying, suppliers and logistics partners.", 30, ["Supplier portal"], []),
        ("Finance", "Finance", "first", "Accounts, payments and card-scheme compliance (PCI DSS).", 18, ["Payment gateway", "Accounts system"], []),
        ("Customer service", "Support", "first", "E-mail, chat and phone support, refunds and complaints.", 35, ["Contact centre", "Help desk"], []),
        ("Technology", "Technology", "first", "Runs the platform, hosting, network and devices. Operates most controls.", 22, ["Network and firewall", "Servers and cloud", "Backups", "Staff devices"], []),
        ("Information security", "Security", "second", "The chief information security officer's team. Sets rules, monitors and leads incident response. Reports to the chief executive.", 4, ["SIEM and sensors"], []),
        ("Legal, compliance and privacy", "Compliance", "second", "Data protection officer, contracts, regulators and privacy requests.", 5, [], []),
        ("People and culture", "HR", "first", "Hiring, joiners and leavers, training and awareness.", 10, ["HR system"], [])]),
    ("Internal audit", "Audit", "third", "Independent assurance, reporting to the audit committee.", 3, [], [])])

CLINIC = ("Board of trustees", "Governing body", "governance", "Sets the direction, approves the security and clinical-governance policies and receives the audit committee's reports.", 0, [], [
    ("Medical director's office", "Executive", "executive", "Accountable for care and for the organisation. Chairs the information security steering committee.", 4, [], [
        ("Clinical departments", "Clinical", "first", "Outpatients, inpatients, emergency and specialities, each led by a clinical head.", 60, ["Electronic health record", "Clinical devices"], []),
        ("Nursing", "Clinical", "first", "Ward and theatre nursing.", 80, ["Electronic health record"], []),
        ("Pharmacy", "Clinical", "first", "Dispensing and stock, controlled drugs.", 9, ["Pharmacy system"], []),
        ("Laboratory and diagnostics", "Clinical", "first", "Laboratory, imaging and their information systems.", 24, ["Laboratory system", "Imaging archive"], []),
        ("Medical records and health information", "Records", "first", "Custodian of patient records. The data owner for the health record system.", 12, ["Electronic health record"], []),
        ("Patient accounts and billing", "Finance", "first", "Billing, insurance claims and payments.", 14, ["Billing system", "Payment terminals"], []),
        ("IT and biomedical engineering", "Technology", "first", "Runs the network, servers and devices, including connected medical equipment.", 10, ["Network and firewall", "Servers", "Backups", "Connected medical devices"], []),
        ("Information security and privacy", "Security", "second", "The chief information security officer and data protection officer. Sets rules, monitors and leads incident response.", 3, ["SIEM and sensors"], []),
        ("Facilities", "Facilities", "first", "Buildings, power, access control and CCTV.", 20, ["CCTV and access control", "Building controls"], [])]),
    ("Internal audit", "Audit", "third", "Independent assurance, reporting to the audit committee.", 2, [], [])])

TEMPLATES = {"college": COLLEGE, "retailer": RETAILER, "clinic": CLINIC}

# which unit owns which kind of node on the map, by a word in the unit's name (first match wins, within the organisation kind)
OWNERS = {
    "college": {"firewall": "IT services", "router": "IT services", "wifi": "IT services", "vpn": "IT services", "dns": "IT services", "lb": "IT services", "proxy": "IT services", "hypervisor": "IT services", "container": "IT services",
                "backup": "IT services", "endpoint": "IT services", "printer": "IT services", "voip": "IT services", "bastion": "IT services", "mail": "IT services", "web": "IT services", "server": "Registrar",
                "database": "Registrar", "dc": "IT services", "cloud": "IT services", "payment": "Finance", "iot": "Estates", "ot": "Estates", "ids": "Information security", "siem": "Information security"},
    "retailer": {"firewall": "Technology", "router": "Technology", "wifi": "Technology", "vpn": "Technology", "dns": "Technology", "lb": "Technology", "proxy": "Technology", "hypervisor": "Technology", "container": "Technology",
                 "backup": "Technology", "endpoint": "Technology", "printer": "Technology", "voip": "Customer service", "bastion": "Technology", "mail": "Technology", "web": "E-commerce", "server": "Technology",
                 "database": "E-commerce", "dc": "Technology", "cloud": "Technology", "payment": "Finance", "iot": "Stores", "ot": "Stores", "ids": "Information security", "siem": "Information security"},
    "clinic": {"firewall": "IT and biomedical", "router": "IT and biomedical", "wifi": "IT and biomedical", "vpn": "IT and biomedical", "dns": "IT and biomedical", "lb": "IT and biomedical", "proxy": "IT and biomedical",
               "hypervisor": "IT and biomedical", "container": "IT and biomedical", "backup": "IT and biomedical", "endpoint": "IT and biomedical", "printer": "IT and biomedical", "voip": "IT and biomedical",
               "bastion": "IT and biomedical", "mail": "IT and biomedical", "web": "IT and biomedical", "server": "Medical records", "database": "Medical records", "dc": "IT and biomedical", "cloud": "IT and biomedical",
               "payment": "Patient accounts", "iot": "Facilities", "ot": "Facilities", "ids": "Information security", "siem": "Information security"},
}

# What the security programme needs somebody to be. Each role: how many people at least, and why (the reasons are the point: a gap is only useful if it says what it risks).
ROLES = {
    "dpo": ("dpo", "Data protection officer", 1, "Someone has to answer to the regulator and to people about their data. A significant data fiduciary under the DPDP Act must appoint one in India."),
    "certin_poc": ("certin_poc", "CERT-In point of contact", 1, "CERT-In's 2022 Directions require a named point of contact for incident reporting, and a reportable incident must be notified within 6 hours."),
    "incident_handler": ("incident_handler", "Incident handlers", 2, "One person cannot cover nights, leave and illness. Two is the least that keeps a response available."),
    "on_call": ("on_call", "On call for security alerts", 2, "Alerts that nobody is on call for are read in the morning."),
    "approver": ("approver", "Approvers of risk acceptance", 1, "A risk that is accepted should be accepted by someone with the authority to do it, and recorded."),
    "control_owner": ("control_owner", "Control owners", 1, "A control with no owner is a control nobody checks."),
    "risk_owner": ("risk_owner", "Risk owners", 1, "Each risk needs a person who answers for it."),
    "auditor": ("auditor", "Internal auditors", 1, "The third line has to exist and be independent of the units it checks."),
}


def _insert(conn, node, parent, sort):
    name, kind, line, desc, headcount, systems, children = node
    cur = conn.execute("INSERT INTO org_units (name, kind, parent_id, head_user_id, headcount, line, description, systems, sort) VALUES (?,?,?,NULL,?,?,?,?,?)",
                       (name, kind, parent, headcount, line, desc, json.dumps(systems), sort))
    for i, c in enumerate(children):
        _insert(conn, c, cur.lastrowid, i)


def seed(conn, org_kind: str, force: bool = False) -> bool:
    """Make the structure for this kind of organisation, unless one exists (or force: replace it, keeping nobody's assignments)."""
    if db.one(conn, "SELECT 1 FROM org_units") and not force:
        return False
    if force:
        conn.execute("UPDATE users SET unit_id=NULL")
        conn.execute("DELETE FROM node_owners")
        conn.execute("DELETE FROM org_units")
    _insert(conn, TEMPLATES.get(org_kind, COLLEGE), None, 0)
    conn.commit()
    return True


def assign_owners(conn, org_kind: str, nodes: list[dict], overwrite: bool = False) -> int:
    """Give each node on the map an owning unit, by what kind of node it is. Nodes that already have an owner keep it."""
    units = db.rows(conn, "SELECT id, name FROM org_units")
    table = OWNERS.get(org_kind, OWNERS["college"])
    n = 0
    for node in nodes:
        if not overwrite and db.one(conn, "SELECT 1 FROM node_owners WHERE node_id=?", (node["id"],)):
            continue
        word = table.get(node["kind"])
        unit = next((u for u in units if word and word.lower() in u["name"].lower()), None)
        if unit:
            conn.execute("INSERT OR REPLACE INTO node_owners (node_id, unit_id) VALUES (?,?)", (node["id"], unit["id"]))
            n += 1
    conn.commit()
    return n


def _name(u: dict) -> str:
    return u.get("full_name") or u["username"]


def governance(conn, users: list[dict]) -> dict:
    """The security roles and who holds them, and the roles that are short."""
    unit_of = {r["id"]: r["name"] for r in db.rows(conn, "SELECT id, name FROM org_units")}
    out, gaps = [], []
    for key, (k, label, need, why) in ROLES.items():
        holders = [{"id": u["id"], "name": _name(u), "unit": unit_of.get(u.get("unit_id"), ""), "title": u.get("job_title", "")} for u in users if k in json.loads(u.get("responsibilities") or "[]")]
        out.append({"role": k, "label": label, "need": need, "holders": holders, "why": why})
        if len(holders) < need:
            gaps.append({"role": k, "label": label, "have": len(holders), "need": need, "why": why, "severity": "high" if k in ("dpo", "certin_poc") else "medium"})
    # the third line must not be the people it checks: an auditor in IT or security is not independent
    aud = next(r for r in out if r["role"] == "auditor")
    lines = {r["name"]: r["line"] for r in db.rows(conn, "SELECT name, line FROM org_units")}
    dep = [h for h in aud["holders"] if lines.get(h["unit"]) in ("first", "second")]
    if dep:
        gaps.append({"role": "auditor", "label": "Independent auditor", "have": len(aud["holders"]) - len(dep), "need": 1, "severity": "medium",
                     "why": f"{', '.join(h['name'] for h in dep)} sit in a unit that operates or sets controls, so they would be checking their own work. Internal audit belongs in the third line and reports to the governing body."})
    return {"roles": out, "gaps": gaps}


def tree(conn, users: list[dict], nodes: list[dict]) -> dict:
    rows = db.rows(conn, "SELECT * FROM org_units ORDER BY parent_id, sort, id")
    by_unit: dict = {}
    for u in users:
        by_unit.setdefault(u.get("unit_id"), []).append({"id": u["id"], "name": _name(u), "title": u.get("job_title", ""), "responsibilities": json.loads(u.get("responsibilities") or "[]"), "manager_id": u.get("manager_id")})
    owners: dict = {}
    for r in db.rows(conn, "SELECT node_id, unit_id FROM node_owners"):
        owners.setdefault(r["unit_id"], []).append(r["node_id"])
    label = {n["id"]: n for n in nodes}
    names = {u["id"]: _name(u) for u in users}
    units = []
    for r in rows:
        units.append({"id": r["id"], "name": r["name"], "kind": r["kind"], "parent_id": r["parent_id"], "line": r["line"], "line_label": LINES.get(r["line"], ""), "description": r["description"], "headcount": r["headcount"],
                      "head_id": r["head_user_id"], "head": names.get(r["head_user_id"], ""), "systems": json.loads(r["systems"] or "[]"), "members": by_unit.get(r["id"], []),
                      "nodes": [{"id": i, "label": label[i]["label"], "kind": label[i]["kind"]} for i in owners.get(r["id"], []) if i in label]})
    return {"units": units, "lines": LINES}
