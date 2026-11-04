"""Spec-driven registers: consent, breaches, internal audit, threat model (STRIDE), risk quantification (FAIR-style) and asset-risk links.

One declarative spec per register drives the table, the validation, the REST API and the form in the interface, so adding a register
is a few lines, and all of them get the same audit trail, change history and role rules.
Field types: text, long, int, real, bool, date, select (fixed options) or a lookup (assets, risks, controls).
"""
import time
from datetime import datetime

from . import db, engine, kb

DAY = 86400
H = 3600


def _d(row, key):
    return row.get(key) or None


# ----------------------------------------------------------------- computed columns
def consent_calc(r):
    flags = []
    if r["children"] and not r["guardian_consent"]:
        flags.append("Child's data without verified parental consent")
    if r["status"] == "withdrawn" and not r["withdrawn_on"]:
        flags.append("Withdrawn but no withdrawal date")
    if r["status"] == "granted" and not r["notice_version"]:
        flags.append("No notice version recorded")
    return {"flags": flags, "state": "gap" if flags else "ok"}


def breach_calc(r):
    out = {"flags": []}
    d = r["discovered"]
    if d and r["certin_reported"]:
        h = (r["certin_reported"] - d) / H
        out["hours_to_certin"] = round(h, 1)
        if h > 6:
            out["flags"].append(f"CERT-In report was {round(h - 6, 1)} h late (6 h limit)")
    elif d and r["status"] != "closed" and time.time() - d > 6 * H:
        out["flags"].append("CERT-In report overdue (6 h limit)")
    if r["personal_data"] and d:
        if r["board_notified"]:
            h = (r["board_notified"] - d) / H
            if h > 72:
                out["flags"].append(f"Board notified {round(h - 72, 1)} h after the 72 h target")
        elif r["status"] != "closed" and time.time() - d > 72 * H:
            out["flags"].append("Data Protection Board notification overdue (72 h)")
        if not r["principals_notified"] and r["status"] != "closed":
            out["flags"].append("Affected people not yet notified")
    sens = {"low": 1, "medium": 2, "high": 4, "critical": 8}.get(r["sensitivity"], 1)
    out["impact_score"] = round(min(100, (max(r["records"], 1) ** 0.5) * sens / 5), 1)  # square root: ten times the records is not ten times the harm
    out["state"] = "gap" if out["flags"] else "ok"
    return out


def audit_calc(r):
    over = bool(r["due"] and r["status"] != "closed" and r["due"] < time.time())
    return {"overdue": over, "state": "gap" if over or (r["severity"] == "major" and r["status"] != "closed") else "ok"}


def threat_calc(r):
    score = r["likelihood"] * r["impact"]
    return {"score": score, "band": "critical" if score >= 16 else "high" if score >= 10 else "medium" if score >= 5 else "low",
            "state": "gap" if score >= 10 and r["status"] != "mitigated" else "ok"}


def fair_calc(r):
    lo, ml, hi = sorted([r["loss_low"], r["loss_likely"], r["loss_high"]])
    pert = (lo + 4 * ml + hi) / 6  # PERT mean of a three-point loss estimate
    ale = r["frequency"] * (r["vulnerability"] / 100) * pert
    return {"expected_loss_per_event": round(pert), "annual_loss_expectancy": round(ale), "state": "ok"}


def asset_risk_calc(r):
    return {"state": "ok"}


L5 = [("1", "1 Rare"), ("2", "2 Unlikely"), ("3", "3 Possible"), ("4", "4 Likely"), ("5", "5 Almost certain")]
I5 = [("1", "1 Minor"), ("2", "2 Moderate"), ("3", "3 Significant"), ("4", "4 Major"), ("5", "5 Severe")]

REGISTERS = {
    "consent": {
        "title": "Consent register", "sub": "Under the DPDP Act, consent must be free, specific, informed and withdrawable. Record each consent you rely on. Use a reference, not the person's name.",
        "icon": "BadgeCheck", "calc": consent_calc,
        "fields": [
            {"key": "principal", "label": "Data principal (reference)", "type": "text", "required": True, "max": 80},
            {"key": "purpose", "label": "Purpose", "type": "text", "required": True, "max": 160},
            {"key": "channel", "label": "Collected through", "type": "select", "options": ["web form", "mobile app", "paper form", "e-mail", "in person", "other"], "default": "web form"},
            {"key": "collected_on", "label": "Collected on", "type": "date", "required": True},
            {"key": "notice_version", "label": "Notice version shown", "type": "text", "max": 40},
            {"key": "status", "label": "Status", "type": "select", "options": ["granted", "withdrawn", "expired"], "default": "granted"},
            {"key": "withdrawn_on", "label": "Withdrawn on", "type": "date"},
            {"key": "children", "label": "Person is under 18", "type": "bool"},
            {"key": "guardian_consent", "label": "Parent/guardian consent verified", "type": "bool"},
        ],
        "columns": ["principal", "purpose", "channel", "collected_on", "status"],
    },
    "breaches": {
        "title": "Breach register", "sub": "Every personal data breach and reportable incident, with the clocks that matter: CERT-In within 6 hours, the Data Protection Board and affected people without delay and a report within 72 hours.",
        "icon": "ShieldX", "calc": breach_calc,
        "fields": [
            {"key": "title", "label": "What happened", "type": "text", "required": True, "max": 160},
            {"key": "discovered", "label": "Discovered at", "type": "datetime", "required": True},
            {"key": "kind", "label": "Type", "type": "select", "options": ["data breach", "ransomware", "phishing", "unauthorised access", "DDoS", "lost device", "vendor breach", "other"], "default": "data breach"},
            {"key": "records", "label": "People or records affected", "type": "int", "default": 0, "min": 0},
            {"key": "sensitivity", "label": "Data sensitivity", "type": "select", "options": ["low", "medium", "high", "critical"], "default": "medium"},
            {"key": "personal_data", "label": "Involves personal data", "type": "bool", "default": True},
            {"key": "certin_reported", "label": "Reported to CERT-In at", "type": "datetime"},
            {"key": "board_notified", "label": "Board notified at", "type": "datetime"},
            {"key": "principals_notified", "label": "Affected people told at", "type": "datetime"},
            {"key": "status", "label": "Status", "type": "select", "options": ["open", "contained", "closed"], "default": "open"},
            {"key": "root_cause", "label": "Root cause", "type": "long", "max": 600},
            {"key": "corrective", "label": "Corrective actions", "type": "long", "max": 600},
        ],
        "columns": ["title", "discovered", "kind", "records", "status"],
    },
    "audit_findings": {
        "title": "Audit findings", "sub": "Internal audit programme: findings against ISO 27001 clauses and your own controls, each with an owner, a due date and a corrective action.",
        "icon": "ClipboardCheck", "calc": audit_calc,
        "fields": [
            {"key": "area", "label": "Audit area", "type": "text", "required": True, "max": 100},
            {"key": "reference", "label": "Clause or control", "type": "lookup", "lookup": "controls"},
            {"key": "finding", "label": "Finding", "type": "long", "required": True, "max": 600},
            {"key": "severity", "label": "Severity", "type": "select", "options": ["major", "minor", "observation"], "default": "minor"},
            {"key": "owner", "label": "Owner", "type": "text", "max": 60},
            {"key": "due", "label": "Due", "type": "date"},
            {"key": "action", "label": "Corrective action", "type": "long", "max": 600},
            {"key": "status", "label": "Status", "type": "select", "options": ["open", "in progress", "closed"], "default": "open"},
        ],
        "columns": ["area", "reference", "severity", "owner", "due", "status"],
    },
    "audit_plan": {
        "title": "Audit plan", "sub": "What will be audited, when and by whom. Plan every area at least once a year.",
        "icon": "CalendarCheck", "calc": asset_risk_calc,
        "fields": [
            {"key": "name", "label": "Audit", "type": "text", "required": True, "max": 120},
            {"key": "scope", "label": "Scope", "type": "long", "max": 400},
            {"key": "scheduled", "label": "Scheduled for", "type": "date", "required": True},
            {"key": "auditor", "label": "Auditor", "type": "text", "max": 60},
            {"key": "status", "label": "Status", "type": "select", "options": ["planned", "in progress", "done", "postponed"], "default": "planned"},
            {"key": "result", "label": "Result summary", "type": "long", "max": 600},
        ],
        "columns": ["name", "scheduled", "auditor", "status"],
    },
    "threats": {
        "title": "Threat model (STRIDE)", "sub": "For each component, list how it could be Spoofed, Tampered with, Repudiated, leak Information, be Denied service or have Privileges elevated, and what stops it.",
        "icon": "Swords", "calc": threat_calc,
        "fields": [
            {"key": "component", "label": "Component", "type": "text", "required": True, "max": 100},
            {"key": "category", "label": "STRIDE category", "type": "select", "options": ["Spoofing", "Tampering", "Repudiation", "Information disclosure", "Denial of service", "Elevation of privilege"], "default": "Spoofing"},
            {"key": "threat", "label": "Threat", "type": "long", "required": True, "max": 500},
            {"key": "mitigation", "label": "Mitigation", "type": "long", "max": 500},
            {"key": "control", "label": "Related control", "type": "lookup", "lookup": "controls"},
            {"key": "likelihood", "label": "Likelihood", "type": "select", "options": L5, "default": "3", "int": True},
            {"key": "impact", "label": "Impact", "type": "select", "options": I5, "default": "3", "int": True},
            {"key": "status", "label": "Status", "type": "select", "options": ["open", "mitigated", "accepted"], "default": "open"},
        ],
        "columns": ["component", "category", "threat", "status"],
    },
    "fair": {
        "title": "Risk quantification (rupees)", "sub": "Express a risk as money: how often it happens, how often it succeeds, and a low, likely and high loss. Expected annual loss is frequency x success rate x the three-point (PERT) average loss. An estimate is only as good as its inputs.",
        "icon": "IndianRupee", "calc": fair_calc,
        "fields": [
            {"key": "scenario", "label": "Scenario", "type": "text", "required": True, "max": 160},
            {"key": "risk_id", "label": "Related risk", "type": "lookup", "lookup": "risks"},
            {"key": "frequency", "label": "Attempts per year", "type": "real", "required": True, "default": 1, "min": 0, "max": 100000},
            {"key": "vulnerability", "label": "Chance an attempt succeeds (%)", "type": "real", "required": True, "default": 20, "min": 0, "max": 100},
            {"key": "loss_low", "label": "Loss if low (Rs)", "type": "real", "required": True, "default": 0, "min": 0},
            {"key": "loss_likely", "label": "Loss if typical (Rs)", "type": "real", "required": True, "default": 0, "min": 0},
            {"key": "loss_high", "label": "Loss if severe (Rs)", "type": "real", "required": True, "default": 0, "min": 0},
            {"key": "basis", "label": "Where the numbers come from", "type": "long", "max": 400},
        ],
        "columns": ["scenario", "risk_id", "frequency", "vulnerability"],
    },
    "asset_risks": {
        "title": "Asset-risk links", "sub": "Tie each risk to the assets it threatens, so the register shows what is actually exposed.",
        "icon": "Link2", "calc": asset_risk_calc,
        "fields": [
            {"key": "asset", "label": "Asset", "type": "lookup", "lookup": "assets", "required": True},
            {"key": "risk_id", "label": "Risk", "type": "lookup", "lookup": "risks", "required": True},
            {"key": "note", "label": "Why it applies", "type": "text", "max": 300},
        ],
        "columns": ["asset", "risk_id", "note"],
    },
}

SQLTYPE = {"text": "TEXT NOT NULL DEFAULT ''", "long": "TEXT NOT NULL DEFAULT ''", "int": "INTEGER NOT NULL DEFAULT 0", "real": "REAL NOT NULL DEFAULT 0", "bool": "INTEGER NOT NULL DEFAULT 0",
           "date": "REAL", "datetime": "REAL", "select": "TEXT NOT NULL DEFAULT ''", "lookup": "TEXT NOT NULL DEFAULT ''"}


def ddl() -> str:
    out = []
    for name, spec in REGISTERS.items():
        cols = []
        for f in spec["fields"]:
            t = SQLTYPE[f["type"]]
            if f["type"] == "select" and f.get("int"):
                t = "INTEGER NOT NULL DEFAULT 3"
            cols.append(f"{f['key']} {t}")
        out.append(f"CREATE TABLE IF NOT EXISTS reg_{name} (id INTEGER PRIMARY KEY, {', '.join(cols)}, created REAL NOT NULL, updated REAL NOT NULL, by TEXT NOT NULL DEFAULT '')")
    out.append("CREATE TABLE IF NOT EXISTS history (id INTEGER PRIMARY KEY, tbl TEXT NOT NULL, rid INTEGER NOT NULL, ts REAL NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, before TEXT NOT NULL DEFAULT '', after TEXT NOT NULL DEFAULT '')")
    out.append("CREATE INDEX IF NOT EXISTS idx_history ON history(tbl, rid)")
    return ";\n".join(out) + ";\n"


def option_values(f):
    return [o[0] if isinstance(o, (list, tuple)) else o for o in f["options"]]


def lookups(conn) -> dict:
    org = engine.get_org(conn)
    risks = [{"value": r["id"], "label": f"{r['id']} {r['title']}"} for r in kb.RISKS if not org or r["id"] in {x["id"] for x in engine.applicable_risks(org["tags"])}]
    return {
        "assets": [{"value": a["name"], "label": a["name"]} for a in db.rows(conn, "SELECT name FROM assets WHERE deleted IS NULL ORDER BY name")],
        "risks": risks,
        "controls": [{"value": c["id"], "label": f"{c['id']} {c['title']}"} for c in kb.CONTROLS],
    }


def clean(spec, body: dict, existing: dict | None = None) -> dict:
    """Validate a payload against the spec. Raises ValueError with a message meant for the person filling the form."""
    out = {}
    for f in spec["fields"]:
        k, t = f["key"], f["type"]
        v = body.get(k, existing.get(k) if existing else f.get("default"))
        if v is None or v == "":
            if f.get("required") and t != "bool":
                raise ValueError(f"{f['label']} is required.")
            out[k] = None if t in ("date", "datetime") else (0 if t in ("int", "real", "bool") else "")
            continue
        if t in ("text", "long", "lookup"):
            v = str(v).strip()
            if len(v) > f.get("max", 200 if t != "long" else 800):
                raise ValueError(f"{f['label']} is too long.")
        elif t == "select":
            if f.get("int"):
                v = int(v)
                if str(v) not in option_values(f):
                    raise ValueError(f"{f['label']} is not one of the choices.")
            elif v not in option_values(f):
                raise ValueError(f"{f['label']} is not one of the choices.")
        elif t == "bool":
            v = int(bool(v))
        elif t in ("int", "real"):
            try:
                v = int(v) if t == "int" else float(v)
            except (TypeError, ValueError):
                raise ValueError(f"{f['label']} must be a number.")
            if v != v or v in (float("inf"), float("-inf")):
                raise ValueError(f"{f['label']} must be a number.")
            if "min" in f and v < f["min"] or "max" in f and v > f["max"]:
                raise ValueError(f"{f['label']} is out of range.")
        elif t in ("date", "datetime"):
            if isinstance(v, str):
                try:
                    v = datetime.fromisoformat(v).timestamp()
                except ValueError:
                    raise ValueError(f"{f['label']} is not a valid date.")
            v = float(v)
            if not (0 < v < 4102444800):
                raise ValueError(f"{f['label']} is not a valid date.")
        out[k] = v
    return out


def history(conn, table: str, rid: int, actor: str, action: str, before=None, after=None) -> None:
    import json

    conn.execute("INSERT INTO history (tbl, rid, ts, actor, action, before, after) VALUES (?,?,?,?,?,?,?)",
                 (table, rid, time.time(), actor, action, json.dumps(before, default=str) if before else "", json.dumps(after, default=str) if after else ""))
