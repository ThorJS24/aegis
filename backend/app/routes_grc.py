"""GRC modules: framework crosswalk, remediation tasks, vendors, vulnerabilities (NVD), privacy operations, policies, network map, metrics."""
import json
import re
import time
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from . import audit, db, engine, frameworks, kb, lifecycle, metrics, network, policies_data, vulns
from .security import actor, ip_of, require

router = APIRouter(prefix="/api", tags=["grc"])
DAY = 86400


def _org(conn):
    org = engine.get_org(conn)
    if not org:
        raise HTTPException(409, "Organisation not configured.")
    return org


def _log(request, user, conn, event, detail, sev="low"):
    audit.log(event, sev, detail, actor(user), ip_of(request), conn=conn)


# ---------------------------------------------------------------- frameworks
@router.get("/frameworks")
def framework_coverage(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    org = _org(conn)
    titles = {c["id"]: c["title"] for c in kb.CONTROLS}
    out = frameworks.coverage(engine.get_levels(conn), engine.applicable_control_ids(org["tags"]))
    out["titles"] = titles
    return out


# --------------------------------------------------------------------- tasks
class TaskIn(BaseModel):
    title: str = Field(min_length=1, max_length=140)
    detail: str = Field(default="", max_length=800)
    priority: int = Field(default=2, ge=1, le=3)
    owner: str = Field(default="", max_length=40)
    due: Optional[float] = None


class TaskPatch(BaseModel):
    title: Optional[str] = Field(default=None, min_length=1, max_length=140)
    detail: Optional[str] = Field(default=None, max_length=800)
    status: Optional[Literal["todo", "doing", "blocked", "done"]] = None
    priority: Optional[int] = Field(default=None, ge=1, le=3)
    owner: Optional[str] = Field(default=None, max_length=40)
    due: Optional[float] = None
    clear_due: bool = False
    rev: Optional[int] = None


@router.get("/tasks")
def tasks(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    now = time.time()
    rows = db.rows(conn, "SELECT * FROM tasks WHERE deleted IS NULL ORDER BY CASE status WHEN 'done' THEN 1 ELSE 0 END, priority DESC, COALESCE(due, 9e15)")
    for r in rows:
        r["overdue"] = bool(r["due"] and r["status"] != "done" and r["due"] < now)
    return rows


@router.post("/tasks")
def add_task(body: TaskIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    cur = conn.execute("INSERT INTO tasks (title, detail, priority, owner, due, created) VALUES (?,?,?,?,?,?)", (body.title.strip(), body.detail, body.priority, body.owner, body.due, time.time()))
    conn.commit()
    lifecycle.record(conn, "task", cur.lastrowid, actor(user), "created", {"title": body.title.strip()})
    _log(request, user, conn, "framework.task_added", f"task {cur.lastrowid}")
    from . import services

    services.fire("task.created", {"id": cur.lastrowid, "title": body.title})
    return {"id": cur.lastrowid}


@router.post("/tasks/from-roadmap/{control_id}")
def task_from_roadmap(control_id: str, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    org = _org(conn)
    levels = engine.get_levels(conn)
    item = next((r for r in engine.roadmap(engine.risk_rows(conn, org["tags"], levels), org["tags"], levels) if r["control_id"] == control_id), None)
    if not item:
        raise HTTPException(404, "That control is not on the roadmap (it may already be at target level).")
    if db.one(conn, "SELECT 1 FROM tasks WHERE source_kind='control' AND source_id=? AND status != 'done' AND deleted IS NULL", (control_id,)):
        raise HTTPException(409, "A task for this control is already open.")
    days = {"0-30 days": 30, "31-60 days": 60, "61-90 days": 90}[item["phase"]]
    cur = conn.execute("INSERT INTO tasks (title, detail, priority, due, source_kind, source_id, created) VALUES (?,?,?,?,?,?,?)",
                       (f"Raise {item['title']} to level {item['target']}", item["guide"], 3 if item["phase"] == "0-30 days" else 2, time.time() + days * DAY, "control", control_id, time.time()))
    conn.commit()
    lifecycle.record(conn, "task", cur.lastrowid, actor(user), "created", {"from_roadmap": control_id})
    _log(request, user, conn, "framework.task_added", f"from roadmap {control_id}")
    return {"id": cur.lastrowid}


@router.patch("/tasks/{task_id}")
def patch_task(task_id: int, body: TaskPatch, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    t = db.one(conn, "SELECT * FROM tasks WHERE id=? AND deleted IS NULL", (task_id,))
    if not t:
        raise HTTPException(404, "Task not found.")
    lifecycle.check_rev(t, body.rev)
    upd = {k: v for k, v in body.model_dump(exclude={"clear_due", "rev"}).items() if v is not None}
    if body.clear_due:
        upd["due"] = None
    if "status" in upd:
        upd["done_at"] = time.time() if upd["status"] == "done" else None
    if upd:
        conn.execute(f"UPDATE tasks SET {', '.join(f'{k}=?' for k in upd)}, rev=rev+1 WHERE id=?", (*upd.values(), task_id))
        conn.commit()
        lifecycle.record(conn, "task", task_id, actor(user), "updated", lifecycle.diff(t, upd, lifecycle.KINDS["task"]["fields"]))
    _log(request, user, conn, "framework.task_updated", f"task {task_id} {sorted(upd)}")
    return {"ok": True}


@router.delete("/tasks/{task_id}")
def del_task(task_id: int, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    if not lifecycle.soft_delete(conn, "task", task_id, actor(user)):
        raise HTTPException(404, "Task not found.")
    _log(request, user, conn, "framework.task_removed", f"task {task_id} moved to the trash")
    return {"ok": True, "trashed": True}


# ------------------------------------------------------------------- vendors
class VendorIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    service: str = Field(default="", max_length=120)
    data_shared: str = Field(default="", max_length=200)
    criticality: int = Field(default=3, ge=1, le=5)
    personal_data: bool = False
    breach_clause: bool = False
    certs: str = Field(default="", max_length=120)
    last_review: Optional[float] = None
    next_review: Optional[float] = None
    owner: str = Field(default="", max_length=60)
    note: str = Field(default="", max_length=300)
    rev: Optional[int] = None


def _vendor_view(v: dict) -> dict:
    now = time.time()
    overdue = bool(v["next_review"] and v["next_review"] < now)
    score = v["criticality"] * 2 + (3 if v["personal_data"] else 0) + (3 if not v["breach_clause"] else 0) + (2 if not v["certs"].strip() else 0) + (3 if overdue else 0)
    reasons = [r for ok, r in ((v["personal_data"], "Handles personal data"), (not v["breach_clause"], "No breach-notification clause"), (not v["certs"].strip(), "No security certification on record"), (overdue, "Review overdue")) if ok]
    return {**v, "personal_data": bool(v["personal_data"]), "breach_clause": bool(v["breach_clause"]), "overdue": overdue, "score": score,
            "tier": "high" if score >= 14 else "medium" if score >= 9 else "low", "reasons": reasons}


@router.get("/vendors")
def vendors(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    return sorted((_vendor_view(v) for v in db.rows(conn, "SELECT * FROM vendors WHERE deleted IS NULL")), key=lambda v: -v["score"])


@router.post("/vendors")
def add_vendor(body: VendorIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    cur = conn.execute("INSERT INTO vendors (name, service, data_shared, criticality, personal_data, breach_clause, certs, last_review, next_review, owner, note, created) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                       (body.name.strip(), body.service, body.data_shared, body.criticality, int(body.personal_data), int(body.breach_clause), body.certs, body.last_review, body.next_review, body.owner, body.note, time.time()))
    conn.commit()
    lifecycle.record(conn, "vendor", cur.lastrowid, actor(user), "created", {"name": body.name.strip()})
    _log(request, user, conn, "framework.vendor_added", f"vendor {cur.lastrowid}")
    return {"id": cur.lastrowid}


@router.put("/vendors/{vendor_id}")
def edit_vendor(vendor_id: int, body: VendorIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    old = db.one(conn, "SELECT * FROM vendors WHERE id=? AND deleted IS NULL", (vendor_id,))
    if not old:
        raise HTTPException(404, "Vendor not found.")
    lifecycle.check_rev(old, body.rev)
    new = {**body.model_dump(), "name": body.name.strip(), "personal_data": int(body.personal_data), "breach_clause": int(body.breach_clause)}
    conn.execute("UPDATE vendors SET name=?, service=?, data_shared=?, criticality=?, personal_data=?, breach_clause=?, certs=?, last_review=?, next_review=?, owner=?, note=?, rev=rev+1 WHERE id=?",
                 (new["name"], body.service, body.data_shared, body.criticality, new["personal_data"], new["breach_clause"], body.certs, body.last_review, body.next_review, body.owner, body.note, vendor_id))
    conn.commit()
    lifecycle.record(conn, "vendor", vendor_id, actor(user), "updated", lifecycle.diff(old, new, lifecycle.KINDS["vendor"]["fields"]))
    _log(request, user, conn, "framework.vendor_updated", f"vendor {vendor_id}")
    return {"ok": True}


@router.delete("/vendors/{vendor_id}")
def del_vendor(vendor_id: int, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    if not lifecycle.soft_delete(conn, "vendor", vendor_id, actor(user)):
        raise HTTPException(404, "Vendor not found.")
    _log(request, user, conn, "framework.vendor_removed", f"vendor {vendor_id} moved to the trash")
    return {"ok": True, "trashed": True}


# ----------------------------------------------------------- vulnerabilities
class SoftwareIn(BaseModel):
    vendor: str = Field(max_length=64)
    product: str = Field(max_length=64)
    version: str = Field(max_length=64)
    label: str = Field(default="", max_length=80)
    asset_id: Optional[int] = None


@router.get("/vulns/software")
def software(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    rows = db.rows(conn, "SELECT s.*, a.name asset_name, a.criticality FROM software s LEFT JOIN assets a ON a.id = s.asset_id AND a.deleted IS NULL ORDER BY s.added DESC")
    for r in rows:
        c = conn.execute("SELECT ts, payload FROM cve_cache WHERE key=?", (vulns.cpe(r["vendor"], r["product"], r["version"]),)).fetchone()
        r["scanned"] = c["ts"] if c else None
        r["cve_count"] = json.loads(c["payload"])["total"] if c else None
    return rows


@router.post("/vulns/software")
def add_software(body: SoftwareIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    v, p, ver = body.vendor.strip().lower(), body.product.strip().lower(), body.version.strip().lower()
    if not vulns.valid(v, p, ver):
        raise HTTPException(422, "Vendor, product and version may contain only letters, digits and . _ + ~ - (as in the CPE name, e.g. apache / http_server / 2.4.49).")
    cur = conn.execute("INSERT INTO software (asset_id, vendor, product, version, label, added) VALUES (?,?,?,?,?,?)", (body.asset_id, v, p, ver, body.label or f"{p} {ver}", time.time()))
    conn.commit()
    _log(request, user, conn, "framework.software_added", f"{v}:{p}:{ver}")
    return {"id": cur.lastrowid}


@router.delete("/vulns/software/{sid}")
def del_software(sid: int, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    conn.execute("DELETE FROM software WHERE id=?", (sid,))
    conn.execute("DELETE FROM vuln_status WHERE software_id=?", (sid,))
    conn.commit()
    _log(request, user, conn, "framework.software_removed", f"software {sid}")
    return {"ok": True}


@router.post("/vulns/scan/{sid}")
def scan(sid: int, request: Request, force: bool = False, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    """Looks the product up in NVD (rate-limited, cached 24 h). One call can take several seconds."""
    s = db.one(conn, "SELECT * FROM software WHERE id=?", (sid,))
    if not s:
        raise HTTPException(404, "Software not found.")
    res = vulns.lookup(conn, s["vendor"], s["product"], s["version"], force)
    _log(request, user, conn, "framework.vulnerability_scan", f"{s['vendor']}:{s['product']}:{s['version']} -> {res['total']} CVEs{' (cached)' if res['cached'] else ''}")
    return {"total": res["total"], "cached": res["cached"], "error": res["error"], "fetched_at": res["fetched_at"]}


@router.get("/vulns/findings")
def findings(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    status = {(r["software_id"], r["cve_id"]): r for r in db.rows(conn, "SELECT * FROM vuln_status")}
    out = []
    for s in db.rows(conn, "SELECT s.*, a.name asset_name, COALESCE(a.criticality, 3) criticality FROM software s LEFT JOIN assets a ON a.id = s.asset_id AND a.deleted IS NULL"):
        c = conn.execute("SELECT payload FROM cve_cache WHERE key=?", (vulns.cpe(s["vendor"], s["product"], s["version"]),)).fetchone()
        for cve in (json.loads(c["payload"])["cves"] if c else []):
            st = status.get((s["id"], cve["id"]), {})
            out.append({**cve, "software_id": s["id"], "software": s["label"], "asset": s["asset_name"], "criticality": s["criticality"],
                        "priority": vulns.priority(cve["score"], s["criticality"]), "status": st.get("status", "open"), "note": st.get("note", "")})
    out.sort(key=lambda f: -f["priority"])
    openf = [f for f in out if f["status"] == "open"]
    return {"findings": out, "summary": {"total": len(out), "open": len(openf), **{k: sum(1 for f in openf if f["severity"] == k.upper()) for k in ("critical", "high", "medium", "low")}}}


SAMPLE_TAG = "(sample)"
_SAMPLE = [
    ("Web server (sample)", 5, [("apache", "http_server", "2.4.49", "Apache web server 2.4.49 (sample)", [("CVE-2099-0001", 9.8, "CRITICAL"), ("CVE-2099-0002", 7.5, "HIGH"), ("CVE-2099-0003", 5.3, "MEDIUM"), ("CVE-2099-0004", 3.7, "LOW")]),
                                ("openssl", "openssl", "1.1.1k", "OpenSSL 1.1.1k (sample)", [("CVE-2099-0005", 7.4, "HIGH"), ("CVE-2099-0006", 5.9, "MEDIUM")])]),
    ("Student portal database (sample)", 5, [("mysql", "mysql", "5.7.30", "MySQL 5.7.30 (sample)", [("CVE-2099-0007", 8.1, "HIGH"), ("CVE-2099-0008", 6.5, "MEDIUM"), ("CVE-2099-0009", 4.3, "MEDIUM"), ("CVE-2099-0010", 2.7, "LOW")])]),
    ("Learning site (sample)", 3, [("wordpress", "wordpress", "5.8", "WordPress 5.8 (sample)", [("CVE-2099-0011", 6.1, "MEDIUM"), ("CVE-2099-0012", 4.8, "MEDIUM"), ("CVE-2099-0013", 3.1, "LOW")])]),
    ("Campus IoT gateway (sample)", 4, [("nginx", "nginx", "1.18.0", "nginx 1.18.0 (sample)", [("CVE-2099-0014", 3.7, "LOW"), ("CVE-2099-0015", 2.2, "LOW")])]),
]


@router.post("/vulns/sample")
def load_sample(request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    """Four made-up systems with software and clearly fake findings (ids from the year 2099), so charts have something to show. They are labelled sample and can be removed."""
    if conn.execute("SELECT COUNT(*) FROM assets WHERE name LIKE ?", (f"%{SAMPLE_TAG}",)).fetchone()[0]:
        raise HTTPException(409, "The sample data is already loaded.")
    now = time.time()
    for name, crit, products in _SAMPLE:
        aid = conn.execute("INSERT INTO assets (name, kind, criticality, data_class, owner, note, created) VALUES (?,?,?,?,?,?,?)", (name, "server", crit, 1, "", "Sample data for demonstration", now)).lastrowid
        for vendor, product, version, label, cves in products:
            conn.execute("INSERT INTO software (asset_id, vendor, product, version, label, added) VALUES (?,?,?,?,?,?)", (aid, vendor, product, version, label, now))
            data = {"cves": [{"id": cid, "score": sc, "severity": sev, "vector": "", "published": "2099-01-01", "summary": "Sample finding for the demonstration. Not a real vulnerability.", "cwe": [], "refs": []} for cid, sc, sev in cves], "total": len(cves)}
            conn.execute("INSERT OR REPLACE INTO cve_cache (key, ts, payload) VALUES (?,?,?)", (vulns.cpe(vendor, product, version), now, json.dumps(data)))
    conn.commit()
    _log(request, user, conn, "framework.vuln_sample_loaded", "sample systems and findings")
    return {"ok": True}


@router.delete("/vulns/sample")
def remove_sample(request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    ids = [r["id"] for r in conn.execute("SELECT id FROM assets WHERE name LIKE ?", (f"%{SAMPLE_TAG}",)).fetchall()]
    for aid in ids:
        for r in conn.execute("SELECT id, vendor, product, version FROM software WHERE asset_id=?", (aid,)).fetchall():
            conn.execute("DELETE FROM vuln_status WHERE software_id=?", (r["id"],))
            conn.execute("DELETE FROM cve_cache WHERE key=?", (vulns.cpe(r["vendor"], r["product"], r["version"]),))
        conn.execute("DELETE FROM software WHERE asset_id=?", (aid,))
        conn.execute("DELETE FROM assets WHERE id=?", (aid,))
    conn.commit()
    _log(request, user, conn, "framework.vuln_sample_removed", f"{len(ids)} sample systems")
    return {"ok": True, "removed": len(ids)}


class VulnStatus(BaseModel):
    software_id: int
    cve_id: str = Field(pattern=r"^CVE-\d{4}-\d{4,9}$")
    status: Literal["open", "accepted", "fixed", "false_positive"]
    note: str = Field(default="", max_length=300)


@router.put("/vulns/status")
def vuln_status(body: VulnStatus, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    conn.execute("INSERT OR REPLACE INTO vuln_status (software_id, cve_id, status, note) VALUES (?,?,?,?)", (body.software_id, body.cve_id, body.status, body.note))
    conn.commit()
    _log(request, user, conn, "framework.vulnerability_status", f"{body.cve_id} -> {body.status}")
    return {"ok": True}


# ------------------------------------------------------------------- privacy
class RopaIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    purpose: str = Field(min_length=1, max_length=300)
    categories: str = Field(default="", max_length=200)
    principals: str = Field(default="", max_length=120)
    basis: Literal["consent", "legitimate_use", "legal_obligation", "employment", "medical_emergency"] = "consent"
    system: str = Field(default="", max_length=100)
    processors: str = Field(default="", max_length=160)
    retention: str = Field(default="", max_length=100)
    cross_border: bool = False
    children: bool = False
    owner: str = Field(default="", max_length=60)


@router.get("/privacy/ropa")
def ropa(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    rows = db.rows(conn, "SELECT * FROM ropa ORDER BY name")
    for r in rows:
        r["cross_border"], r["children"] = bool(r["cross_border"]), bool(r["children"])
        r["gaps"] = [g for ok, g in ((not r["retention"].strip(), "No retention period"), (not r["owner"].strip(), "No owner"), (r["children"] and r["basis"] == "consent", "Children: confirm verifiable parental consent (DPDP s.9)"),
                                     (r["cross_border"], "Cross-border transfer: check government restrictions (DPDP s.16)"), (not r["processors"].strip() and r["system"].lower().startswith(("cloud", "saas")), "Cloud system but no processor listed")) if ok]
    return rows


@router.post("/privacy/ropa")
def add_ropa(body: RopaIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    cur = conn.execute("INSERT INTO ropa (name, purpose, categories, principals, basis, system, processors, retention, cross_border, children, owner, created) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                       (body.name.strip(), body.purpose, body.categories, body.principals, body.basis, body.system, body.processors, body.retention, int(body.cross_border), int(body.children), body.owner, time.time()))
    conn.commit()
    _log(request, user, conn, "privacy.ropa_added", f"record {cur.lastrowid}")
    return {"id": cur.lastrowid}


@router.put("/privacy/ropa/{rid}")
def edit_ropa(rid: int, body: RopaIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    cur = conn.execute("UPDATE ropa SET name=?, purpose=?, categories=?, principals=?, basis=?, system=?, processors=?, retention=?, cross_border=?, children=?, owner=? WHERE id=?",
                       (body.name.strip(), body.purpose, body.categories, body.principals, body.basis, body.system, body.processors, body.retention, int(body.cross_border), int(body.children), body.owner, rid))
    conn.commit()
    if cur.rowcount != 1:
        raise HTTPException(404, "Record not found.")
    _log(request, user, conn, "privacy.ropa_updated", f"record {rid}")
    return {"ok": True}


@router.delete("/privacy/ropa/{rid}")
def del_ropa(rid: int, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    conn.execute("DELETE FROM ropa WHERE id=?", (rid,))
    conn.commit()
    _log(request, user, conn, "privacy.ropa_removed", f"record {rid}")
    return {"ok": True}


SLA_DAYS = 30  # internal target; confirm the period prescribed in the DPDP Rules


class DsrIn(BaseModel):
    kind: Literal["access", "correction", "erasure", "grievance", "nomination"]
    requester: str = Field(min_length=1, max_length=80)  # use a reference or initials: avoid storing more personal data than needed
    received: Optional[float] = None
    note: str = Field(default="", max_length=400)


class DsrPatch(BaseModel):
    status: Optional[Literal["open", "verifying", "fulfilled", "rejected"]] = None
    note: Optional[str] = Field(default=None, max_length=400)
    handler: Optional[str] = Field(default=None, max_length=40)


@router.get("/privacy/dsr")
def dsr_list(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    now = time.time()
    rows = db.rows(conn, "SELECT * FROM dsr ORDER BY CASE WHEN status IN ('fulfilled','rejected') THEN 1 ELSE 0 END, due")
    for r in rows:
        r["open"] = r["status"] in ("open", "verifying")
        r["days_left"] = round((r["due"] - now) / DAY, 1) if r["open"] else None
        r["overdue"] = bool(r["open"] and r["due"] < now)
    return rows


@router.post("/privacy/dsr")
def dsr_add(body: DsrIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    rec = body.received or time.time()
    cur = conn.execute("INSERT INTO dsr (kind, requester, received, due, note) VALUES (?,?,?,?,?)", (body.kind, body.requester.strip(), rec, rec + SLA_DAYS * DAY, body.note))
    conn.commit()
    _log(request, user, conn, "privacy.request_logged", f"{body.kind} request {cur.lastrowid}")
    return {"id": cur.lastrowid}


@router.patch("/privacy/dsr/{rid}")
def dsr_patch(rid: int, body: DsrPatch, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    if not db.one(conn, "SELECT 1 FROM dsr WHERE id=?", (rid,)):
        raise HTTPException(404, "Request not found.")
    upd = {k: v for k, v in body.model_dump().items() if v is not None}
    if "status" in upd:
        upd["closed"] = time.time() if upd["status"] in ("fulfilled", "rejected") else None
    if upd:
        conn.execute(f"UPDATE dsr SET {', '.join(f'{k}=?' for k in upd)} WHERE id=?", (*upd.values(), rid))
        conn.commit()
    _log(request, user, conn, "privacy.request_updated", f"request {rid} {sorted(upd)}")
    return {"ok": True}


@router.get("/privacy/summary")
def privacy_summary(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    now = time.time()
    d = db.rows(conn, "SELECT * FROM dsr")
    closed = [r for r in d if r["closed"]]
    return {"ropa": conn.execute("SELECT COUNT(*) FROM ropa").fetchone()[0], "children": conn.execute("SELECT COUNT(*) FROM ropa WHERE children=1").fetchone()[0],
            "cross_border": conn.execute("SELECT COUNT(*) FROM ropa WHERE cross_border=1").fetchone()[0],
            "requests_open": sum(1 for r in d if r["status"] in ("open", "verifying")), "requests_overdue": sum(1 for r in d if r["status"] in ("open", "verifying") and r["due"] < now),
            "requests_closed": len(closed), "mean_days_to_close": round(sum(r["closed"] - r["received"] for r in closed) / len(closed) / DAY, 1) if closed else None,
            "sla_days": SLA_DAYS}


# ------------------------------------------------------------------ policies
def _seed_policies(conn, org_name: str):
    have = {r[0] for r in conn.execute("SELECT key FROM policies")}
    for p in policies_data.POLICIES:
        if p["key"] not in have:
            conn.execute("INSERT INTO policies (key, title, body, updated) VALUES (?,?,?,?)", (p["key"], p["title"], p["body"].replace("{org}", org_name), time.time()))
    conn.commit()


@router.get("/policies")
def policies(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    _seed_policies(conn, _org(conn)["name"])
    total = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    meta = {p["key"]: p for p in policies_data.POLICIES}
    out = []
    for r in db.rows(conn, "SELECT key, title, version, status, owner, approved_at, review_by, updated FROM policies"):
        acks = conn.execute("SELECT COUNT(*) FROM policy_acks WHERE policy_key=? AND version=?", (r["key"], r["version"])).fetchone()[0]
        mine = bool(db.one(conn, "SELECT 1 FROM policy_acks WHERE policy_key=? AND user_id=? AND version=?", (r["key"], user["id"], r["version"])))
        out.append({**r, "acks": acks, "users": total, "acked_by_me": mine, "controls": meta.get(r["key"], {}).get("controls", []), "basis": meta.get(r["key"], {}).get("basis", ""),
                    "review_due": bool(r["review_by"] and r["review_by"] < time.time())})
    order = [p["key"] for p in policies_data.POLICIES]
    return sorted(out, key=lambda x: order.index(x["key"]) if x["key"] in order else 99)


@router.get("/policies/{key}")
def policy(key: str, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    _seed_policies(conn, _org(conn)["name"])
    r = db.one(conn, "SELECT * FROM policies WHERE key=?", (key,))
    if not r:
        raise HTTPException(404, "Policy not found.")
    return r


class PolicyPatch(BaseModel):
    body: Optional[str] = Field(default=None, max_length=12000)
    owner: Optional[str] = Field(default=None, max_length=60)
    status: Optional[Literal["draft", "approved"]] = None


@router.patch("/policies/{key}")
def patch_policy(key: str, body: PolicyPatch, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    r = db.one(conn, "SELECT * FROM policies WHERE key=?", (key,))
    if not r:
        raise HTTPException(404, "Policy not found.")
    upd = {}
    if body.owner is not None:
        upd["owner"] = body.owner
    if body.body is not None and body.body != r["body"]:
        upd.update(body=body.body, version=r["version"] + 1, status="draft", approved_at=None)  # a changed text needs a new approval and new acknowledgements
    if body.status == "approved":
        if user["role"] != "admin":
            raise HTTPException(403, "Only an administrator can approve a policy.")
        if "body" in upd or r["status"] != "approved":
            upd.update(status="approved", approved_at=time.time(), review_by=time.time() + 365 * DAY)
    elif body.status == "draft":
        upd["status"] = "draft"
    upd["updated"] = time.time()
    conn.execute(f"UPDATE policies SET {', '.join(f'{k}=?' for k in upd)} WHERE key=?", (*upd.values(), key))
    conn.commit()
    _log(request, user, conn, "framework.policy_updated", f"{key} {sorted(k for k in upd if k != 'updated')}", "low" if body.status != "approved" else "medium")
    return {"ok": True}


@router.post("/policies/{key}/ack")
def ack_policy(key: str, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    r = db.one(conn, "SELECT version, status FROM policies WHERE key=?", (key,))
    if not r:
        raise HTTPException(404, "Policy not found.")
    if r["status"] != "approved":
        raise HTTPException(409, "Only approved policies can be acknowledged.")
    conn.execute("INSERT OR IGNORE INTO policy_acks (policy_key, user_id, version, ts) VALUES (?,?,?,?)", (key, user["id"], r["version"], time.time()))
    conn.commit()
    _log(request, user, conn, "framework.policy_acknowledged", f"{key} v{r['version']}", "info")
    return {"ok": True}


# ------------------------------------------------------------------- network
ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}$")


class NodeIn(BaseModel):
    id: str
    label: str = Field(max_length=60)
    kind: str
    zone: str
    x: float = 0
    y: float = 0


class EdgeIn(BaseModel):
    id: str
    src: str
    dst: str
    proto: Literal["any", "tcp", "udp", "icmp"] = "any"
    port: int = Field(default=0, ge=0, le=65535)


class NetworkIn(BaseModel):
    nodes: list[NodeIn] = Field(max_length=80)
    edges: list[EdgeIn] = Field(max_length=200)


def _patched(conn) -> set:
    r = db.one(conn, "SELECT value FROM settings WHERE key='fw_patched'")
    try:
        return set(json.loads(r["value"])) if r else set()
    except ValueError:
        return set()


def _set_patched(conn, ids: set) -> None:
    conn.execute("DELETE FROM settings WHERE key='fw_patched'")
    if ids:
        conn.execute("INSERT INTO settings (key, value) VALUES ('fw_patched', ?)", (json.dumps(sorted(ids)),))
    conn.commit()


def _net_state(conn, org):
    nodes = db.rows(conn, "SELECT * FROM network_nodes")
    if not nodes:
        _store_net(conn, *network.template("flat"), sample=True)
        nodes = db.rows(conn, "SELECT * FROM network_nodes")
    edges = db.rows(conn, "SELECT * FROM network_edges")
    sample = bool(db.one(conn, "SELECT 1 FROM settings WHERE key='network_sample'"))
    patched = _patched(conn) & {n["id"] for n in nodes}
    return {"nodes": nodes, "edges": edges, "sample": sample, "analysis": network.analyse(nodes, edges, org["tags"], patched), "patched": sorted(patched), "zones": network.ZONES, "kinds": network.KINDS}


def _store_net(conn, nodes, edges, sample: bool):
    conn.execute("DELETE FROM network_edges")
    conn.execute("DELETE FROM network_nodes")
    conn.executemany("INSERT INTO network_nodes VALUES (?,?,?,?,?,?)", [(n["id"], n["label"], n["kind"], n["zone"], n["x"], n["y"]) for n in nodes])
    conn.executemany("INSERT INTO network_edges VALUES (?,?,?,?,?)", [(e["id"], e["src"], e["dst"], e["proto"], e["port"]) for e in edges])
    conn.execute("DELETE FROM settings WHERE key='network_sample'")
    if sample:
        conn.execute("INSERT INTO settings (key, value) VALUES ('network_sample', '1')")
    conn.commit()


@router.get("/network")
def get_network(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    return _net_state(conn, _org(conn))


@router.put("/network")
def put_network(body: NetworkIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    ids = {n.id for n in body.nodes}
    if len(ids) != len(body.nodes) or not all(ID_RE.match(i) for i in ids):
        raise HTTPException(422, "Node ids must be unique and use letters, digits, dash or underscore.")
    for n in body.nodes:
        if n.kind not in network.KINDS or n.zone not in network.ZONES:
            raise HTTPException(422, "Unknown node type or zone.")
    for e in body.edges:
        if e.src not in ids or e.dst not in ids or not ID_RE.match(e.id):
            raise HTTPException(422, "Every connection must join two existing nodes.")
    _store_net(conn, [n.model_dump() for n in body.nodes], [e.model_dump() for e in body.edges], sample=False)
    _set_patched(conn, _patched(conn) & ids)
    _log(request, user, conn, "framework.network_saved", f"{len(body.nodes)} nodes, {len(body.edges)} links")
    return _net_state(conn, _org(conn))


@router.post("/network/template/{name}")
def net_template(name: Literal["flat", "segmented", "campus"], request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    _store_net(conn, *network.template(name), sample=True)
    _set_patched(conn, set())
    _log(request, user, conn, "framework.network_template", name)
    return _net_state(conn, _org(conn))


@router.get("/network/templates")
def net_templates(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    """The two built-in designs, for side-by-side comparison. Read-only: nothing is stored."""
    org = _org(conn)
    out = {}
    for name in ("flat", "segmented"):
        nodes, edges = network.template(name)
        out[name] = {"nodes": nodes, "edges": edges, "score": network.analyse(nodes, edges, org["tags"])["score"]}
    return out


@router.post("/network/firmware/{node_id}")
def update_firmware(node_id: str, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    """Records that a device's firmware was updated. It stops counting as outdated in the analysis, and the change is audited."""
    n = db.one(conn, "SELECT * FROM network_nodes WHERE id=?", (node_id,))
    if not n:
        raise HTTPException(404, "No such device on the map.")
    _set_patched(conn, _patched(conn) | {node_id})
    _log(request, user, conn, "framework.firmware_updated", f"{n['label']} ({n['kind']}, {node_id})")
    return _net_state(conn, _org(conn))


@router.delete("/network/firmware")
def reset_firmware(request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    _set_patched(conn, set())
    _log(request, user, conn, "framework.firmware_reset", "all devices back to their original image")
    return _net_state(conn, _org(conn))


# ------------------------------------------------------------------- metrics
@router.get("/metrics")
def get_metrics(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    if conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0] == 0:
        metrics.take(conn, force=True)
    snaps = db.rows(conn, "SELECT * FROM snapshots WHERE ts > ? ORDER BY ts", (time.time() - 120 * DAY,))
    return {"snapshots": snaps, "kpis": metrics.kpis(conn)}


@router.post("/metrics/snapshot")
def snapshot(request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    metrics.take(conn, force=True)
    _log(request, user, conn, "framework.snapshot", "manual snapshot")
    return {"ok": True}
