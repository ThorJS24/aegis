"""Extended GRC modules: risk treatment and appetite, exceptions, continuity, awareness, evidence, checklists,
email-authentication checker, custom detection rules, ATT&CK coverage, inbox, search and executive summary."""
import hashlib
import json
import re
import time
import urllib.parse
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from . import ai, audit, customrules, db, emailcheck, engine, ext_data, kb, lifecycle, metrics, scheduler, siem, uploads
from .bus import bus
from .security import actor, ip_of, require

router = APIRouter(prefix="/api", tags=["ext"])
DAY = 86400
BAND_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _org(conn):
    org = engine.get_org(conn)
    if not org:
        raise HTTPException(409, "Organisation not configured.")
    return org


def _log(request, user, conn, event, detail, sev="low"):
    audit.log(event, sev, detail, actor(user), ip_of(request), conn=conn)


def _get_setting(conn, key, default):
    r = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return r["value"] if r else default


# ------------------------------------------------------------ risk treatment
class AppetiteIn(BaseModel):
    level: Literal["low", "medium", "high"]


class TreatIn(BaseModel):
    decision: Literal["mitigate", "accept", "transfer", "avoid"]
    owner: str = Field(default="", max_length=40)
    rationale: str = Field(default="", max_length=600)
    expires: Optional[float] = None


@router.get("/treatments")
def treatments(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    org = _org(conn)
    appetite = _get_setting(conn, "risk_appetite", "medium")
    tmap = {t["risk_id"]: t for t in db.rows(conn, "SELECT * FROM treatments")}
    now, out = time.time(), []
    for r in engine.risk_rows(conn, org["tags"], engine.get_levels(conn)):
        t = tmap.get(r["id"])
        expired = bool(t and t["expires"] and t["expires"] < now)
        outside = BAND_RANK[r["band"]] > BAND_RANK[appetite]
        pending = bool(t and t["decision"] == "accept" and not t["approved_by"])
        out.append({"id": r["id"], "title": r["title"], "domain": r["domain"], "band": r["band"], "live": r["live"], "treatment": t,
                    "outside_appetite": outside, "expired": expired, "pending_approval": pending,
                    "needs_decision": outside and (not t or expired)})
    out.sort(key=lambda x: (-x["needs_decision"], -x["live"]))
    return {"appetite": appetite, "risks": out,
            "summary": {"needs_decision": sum(1 for x in out if x["needs_decision"]), "accepted": sum(1 for x in out if x["treatment"] and x["treatment"]["decision"] == "accept"),
                        "pending_approval": sum(1 for x in out if x["pending_approval"]), "expired": sum(1 for x in out if x["expired"])}}


@router.put("/treatments/appetite")
def set_appetite(body: AppetiteIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    conn.execute("INSERT OR REPLACE INTO settings (key,value) VALUES ('risk_appetite',?)", (body.level,))
    conn.commit()
    _log(request, user, conn, "framework.appetite_set", body.level, "medium")
    return {"ok": True}


@router.put("/treatments/{risk_id}")
def put_treatment(risk_id: str, body: TreatIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    if risk_id not in {r["id"] for r in kb.RISKS}:
        raise HTTPException(404, "Unknown risk.")
    if body.decision == "accept" and (not body.rationale.strip() or not body.expires):
        raise HTTPException(422, "Accepting a risk needs a rationale and an expiry date.")
    if body.expires and body.expires > time.time() + 366 * DAY:
        raise HTTPException(422, "Acceptance can last at most one year before it must be reviewed.")
    approved = actor(user) if body.decision != "accept" or user["role"] == "admin" else ""
    conn.execute("INSERT OR REPLACE INTO treatments (risk_id,decision,owner,rationale,expires,approved_by,updated) VALUES (?,?,?,?,?,?,?)",
                 (risk_id, body.decision, body.owner, body.rationale, body.expires, approved, time.time()))
    conn.commit()
    _log(request, user, conn, "framework.risk_treatment", f"{risk_id} -> {body.decision}{'' if approved else ' (awaiting admin approval)'}", "medium")
    return {"ok": True, "approved": bool(approved)}


@router.post("/treatments/{risk_id}/approve")
def approve_treatment(risk_id: str, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    t = db.one(conn, "SELECT * FROM treatments WHERE risk_id=?", (risk_id,))
    if not t:
        raise HTTPException(404, "No treatment recorded.")
    conn.execute("UPDATE treatments SET approved_by=? WHERE risk_id=?", (actor(user), risk_id))
    conn.commit()
    _log(request, user, conn, "framework.risk_accept_approved", risk_id, "medium")
    return {"ok": True}


@router.delete("/treatments/{risk_id}")
def del_treatment(risk_id: str, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    conn.execute("DELETE FROM treatments WHERE risk_id=?", (risk_id,))
    conn.commit()
    _log(request, user, conn, "framework.risk_treatment_cleared", risk_id)
    return {"ok": True}


# ---------------------------------------------------------------- exceptions
class ExcIn(BaseModel):
    title: str = Field(min_length=1, max_length=140)
    policy: str = Field(default="", max_length=60)
    justification: str = Field(default="", max_length=600)
    compensating: str = Field(default="", max_length=400)
    owner: str = Field(default="", max_length=40)
    expires: float


@router.get("/exceptions")
def exceptions(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    now = time.time()
    rows = db.rows(conn, "SELECT * FROM exceptions ORDER BY expires")
    for r in rows:
        r["expired"] = r["expires"] < now and r["status"] != "closed"
    return rows


@router.post("/exceptions")
def add_exception(body: ExcIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    if body.expires > time.time() + 366 * DAY or body.expires < time.time():
        raise HTTPException(422, "An exception must expire within the next year.")
    cur = conn.execute("INSERT INTO exceptions (title,policy,justification,compensating,owner,expires,created) VALUES (?,?,?,?,?,?,?)",
                       (body.title.strip(), body.policy, body.justification, body.compensating, body.owner, body.expires, time.time()))
    conn.commit()
    _log(request, user, conn, "framework.exception_requested", f"exception {cur.lastrowid}: {body.title[:60]}", "medium")
    return {"id": cur.lastrowid}


@router.post("/exceptions/{eid}/{action}")
def exception_action(eid: int, action: Literal["approve", "reject", "close"], request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    st = {"approve": "approved", "reject": "rejected", "close": "closed"}[action]
    if not conn.execute("UPDATE exceptions SET status=?, approved_by=? WHERE id=?", (st, actor(user), eid)).rowcount:
        raise HTTPException(404, "No such exception.")
    conn.commit()
    _log(request, user, conn, "framework.exception_" + st, f"exception {eid}", "medium")
    return {"ok": True}


# ---------------------------------------------------------------- continuity
class BcpIn(BaseModel):
    system: str = Field(min_length=1, max_length=80)
    rto_h: float = Field(ge=0.25, le=720)
    rpo_h: float = Field(ge=0, le=720)
    strategy: str = Field(default="", max_length=60)
    backup_last: Optional[float] = None
    last_test: Optional[float] = None
    test_result: Literal["untested", "passed", "partial", "failed"] = "untested"
    owner: str = Field(default="", max_length=40)
    note: str = Field(default="", max_length=400)


def _bcp_flags(r, now):
    r["test_overdue"] = not r["last_test"] or now - r["last_test"] > 365 * DAY
    r["backup_gap"] = bool(r["backup_last"] and (now - r["backup_last"]) / 3600 > max(r["rpo_h"], 1))  # newest backup older than the RPO
    return r


@router.get("/continuity")
def continuity(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    now = time.time()
    rows = [_bcp_flags(r, now) for r in db.rows(conn, "SELECT * FROM continuity ORDER BY rto_h")]
    return {"systems": rows, "strategies": ext_data.STRATEGIES, "note": ext_data.BCP_TEMPLATE_NOTE,
            "summary": {"total": len(rows), "untested": sum(1 for r in rows if r["test_overdue"]), "backup_gaps": sum(1 for r in rows if r["backup_gap"]),
                        "failed": sum(1 for r in rows if r["test_result"] == "failed")}}


@router.post("/continuity")
def add_bcp(body: BcpIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    d = body.model_dump()
    cur = conn.execute("INSERT INTO continuity (system,rto_h,rpo_h,strategy,backup_last,last_test,test_result,owner,note) VALUES (:system,:rto_h,:rpo_h,:strategy,:backup_last,:last_test,:test_result,:owner,:note)", d)
    conn.commit()
    _log(request, user, conn, "framework.continuity_added", body.system)
    return {"id": cur.lastrowid}


@router.put("/continuity/{rid}")
def put_bcp(rid: int, body: BcpIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    if not conn.execute("UPDATE continuity SET system=:system,rto_h=:rto_h,rpo_h=:rpo_h,strategy=:strategy,backup_last=:backup_last,last_test=:last_test,test_result=:test_result,owner=:owner,note=:note WHERE id=:id", {**body.model_dump(), "id": rid}).rowcount:
        raise HTTPException(404, "No such system.")
    conn.commit()
    _log(request, user, conn, "framework.continuity_updated", f"{body.system}: test {body.test_result}")
    return {"ok": True}


@router.delete("/continuity/{rid}")
def del_bcp(rid: int, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    conn.execute("DELETE FROM continuity WHERE id=?", (rid,))
    conn.commit()
    _log(request, user, conn, "framework.continuity_removed", str(rid))
    return {"ok": True}


# ----------------------------------------------------------------- awareness
class AwareIn(BaseModel):
    kind: Literal["phish_sim", "training"]
    name: str = Field(min_length=1, max_length=100)
    held: float
    audience: int = Field(ge=1, le=100000)
    clicked: int = Field(default=0, ge=0)
    reported: int = Field(default=0, ge=0)
    completed: int = Field(default=0, ge=0)
    note: str = Field(default="", max_length=300)


@router.get("/awareness")
def awareness(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    rows = db.rows(conn, "SELECT * FROM awareness ORDER BY held DESC")
    for r in rows:
        a = max(r["audience"], 1)
        r["click_rate"] = round(r["clicked"] / a * 100, 1) if r["kind"] == "phish_sim" else None
        r["report_rate"] = round(r["reported"] / a * 100, 1) if r["kind"] == "phish_sim" else None
        r["completion_rate"] = round(r["completed"] / a * 100, 1) if r["kind"] == "training" else None
    sims = [r for r in rows if r["kind"] == "phish_sim"]
    trn = [r for r in rows if r["kind"] == "training"]
    return {"campaigns": rows, "trend": [{"date": time.strftime("%Y-%m-%d", time.localtime(r["held"])), "click": r["click_rate"], "report": r["report_rate"]} for r in reversed(sims)],
            "summary": {"latest_click_rate": sims[0]["click_rate"] if sims else None, "latest_report_rate": sims[0]["report_rate"] if sims else None,
                        "latest_completion": trn[0]["completion_rate"] if trn else None, "campaigns": len(rows)}}


@router.post("/awareness")
def add_awareness(body: AwareIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    if max(body.clicked, body.reported, body.completed) > body.audience:
        raise HTTPException(422, "Counts cannot exceed the audience size.")
    cur = conn.execute("INSERT INTO awareness (kind,name,held,audience,clicked,reported,completed,note) VALUES (?,?,?,?,?,?,?,?)",
                       (body.kind, body.name.strip(), body.held, body.audience, body.clicked, body.reported, body.completed, body.note))
    conn.commit()
    _log(request, user, conn, "framework.awareness_logged", f"{body.kind}: {body.name[:60]}")
    return {"id": cur.lastrowid}


@router.delete("/awareness/{rid}")
def del_awareness(rid: int, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    conn.execute("DELETE FROM awareness WHERE id=?", (rid,))
    conn.commit()
    _log(request, user, conn, "framework.awareness_removed", str(rid))
    return {"ok": True}


# ------------------------------------------------------------------ evidence
class EvIn(BaseModel):
    control_id: str
    title: str = Field(min_length=1, max_length=140)
    url: str = Field(default="", max_length=400, pattern=r"^(https?://\S+)?$")
    note: str = Field(default="", max_length=400)


@router.get("/evidence")
def evidence(control_id: Optional[str] = None, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    cols = "e.*, f.id AS file_id, f.name AS file_name, f.size AS file_size, f.sha256 AS file_sha256, f.scanned AS file_scanned"
    join = "FROM evidence e LEFT JOIN files f ON f.evidence_id = e.id"
    trash = " AND e.deleted IS NULL"
    if control_id:
        return db.rows(conn, f"SELECT {cols} {join} WHERE e.control_id=?{trash} ORDER BY e.added DESC", (control_id,))
    return db.rows(conn, f"SELECT {cols} {join} WHERE e.deleted IS NULL ORDER BY e.added DESC LIMIT 500")


@router.post("/evidence")
def add_evidence(body: EvIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    if body.control_id not in kb.CONTROL_INDEX:
        raise HTTPException(404, "Unknown control.")
    cur = conn.execute("INSERT INTO evidence (control_id,title,url,note,added,by) VALUES (?,?,?,?,?,?)", (body.control_id, body.title.strip(), body.url, body.note, time.time(), actor(user)))
    conn.commit()
    lifecycle.record(conn, "evidence", cur.lastrowid, actor(user), "created", {"title": body.title.strip(), "control": body.control_id})
    _log(request, user, conn, "framework.evidence_added", f"{body.control_id}: {body.title[:60]}")
    return {"id": cur.lastrowid}


@router.get("/uploads/status")
def upload_status(user=Depends(require("viewer"))):
    return {"max_mb": uploads.MAX_BYTES // 1024 // 1024, "types": sorted(uploads.ALLOWED), "scanner": uploads.scanner()}


@router.post("/evidence/upload")
async def upload_evidence(request: Request, control_id: str, name: str, title: str = "", note: str = "", user=Depends(require("analyst"))):
    """Attach a file as evidence. The body is the raw file (not multipart); the name, type and content are all checked."""
    data = await request.body()
    if control_id not in kb.CONTROL_INDEX:
        raise HTTPException(404, "Unknown control.")
    if len(title) > 140 or len(note) > 400:
        raise HTTPException(422, "Title or note too long.")
    try:
        clean = uploads.clean_name(name)
        ext = uploads.extension(clean)
        uploads.check_content(ext, data)
        verdict = uploads.scan(data)
    except uploads.Rejected as e:
        conn0 = db.connect()
        try:
            _log(request, user, conn0, "data.upload_rejected", f"{control_id}: {str(e)[:120]}", "medium")
        finally:
            conn0.close()
        raise HTTPException(422, str(e))
    stored, digest = uploads.write(data)
    conn = db.connect()
    try:
        cur = conn.execute("INSERT INTO evidence (control_id,title,url,note,added,by) VALUES (?,?,?,?,?,?)",
                           (control_id, (title.strip() or clean)[:140], "", note, time.time(), actor(user)))
        conn.execute("INSERT INTO files (evidence_id,name,size,mime,sha256,stored,scanned,added,by) VALUES (?,?,?,?,?,?,?,?,?)",
                     (cur.lastrowid, clean, len(data), uploads.ALLOWED[ext][0], digest, stored, verdict, time.time(), actor(user)))
        conn.commit()
        lifecycle.record(conn, "evidence", cur.lastrowid, actor(user), "created", {"title": (title.strip() or clean)[:140], "control": control_id, "file": clean, "sha256": digest})
        # the hash goes into the tamper-evident audit chain, so the file's content is pinned by the log as well as by the database
        _log(request, user, conn, "data.file_uploaded", f"{control_id}: {clean} {len(data)} bytes sha256={digest[:16]} scan={verdict}", "low")
        return {"id": cur.lastrowid, "sha256": digest, "scanned": verdict}
    except Exception:
        uploads.remove(stored)
        raise
    finally:
        conn.close()


@router.get("/files/{fid}")
def download_file(fid: int, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    f = db.one(conn, "SELECT f.* FROM files f JOIN evidence e ON e.id = f.evidence_id WHERE f.id=? AND e.deleted IS NULL", (fid,))
    if not f:
        raise HTTPException(404, "No such file.")
    try:
        data = uploads.read(f["stored"])
    except Exception:
        _log(request, user, conn, "forensics.file_unreadable", f"file {fid} could not be decrypted", "critical")
        raise HTTPException(409, "The stored file failed its integrity check and cannot be served.")
    if hashlib.sha256(data).hexdigest() != f["sha256"]:
        _log(request, user, conn, "forensics.file_hash_mismatch", f"file {fid} no longer matches its recorded hash", "critical")
        raise HTTPException(409, "The stored file no longer matches its recorded hash and cannot be served.")
    _log(request, user, conn, "data.file_downloaded", f"file {fid} {f['name'][:60]}", "info")
    safe = urllib.parse.quote(f["name"])
    return Response(data, media_type=f["mime"], headers={"Content-Disposition": f"attachment; filename*=UTF-8''{safe}", "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"})


@router.delete("/evidence/{rid}")
def del_evidence(rid: int, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    """Moves the item (and its file, which stays encrypted on disk) to the trash; it is purged after 30 days or by an administrator."""
    if not lifecycle.soft_delete(conn, "evidence", rid, actor(user)):
        raise HTTPException(404, "Evidence not found.")
    _log(request, user, conn, "framework.evidence_removed", f"{rid} moved to the trash")
    return {"ok": True, "trashed": True}


# ---------------------------------------------------------------- checklists
class CheckIn(BaseModel):
    status: Literal["yes", "partial", "no", "na"]
    note: str = Field(default="", max_length=300)


@router.get("/checklists")
def checklists(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    state = {(r["cset"], r["ckey"]): r for r in db.rows(conn, "SELECT * FROM checks")}
    out = {}
    for name, cl in ext_data.CHECKLISTS.items():
        items = []
        for key, title, guide, ctrl in cl["items"]:
            s = state.get((name, key))
            items.append({"key": key, "title": title, "guide": guide, "control": ctrl, "control_title": kb.CONTROL_INDEX[ctrl]["title"],
                          "status": s["status"] if s else None, "note": s["note"] if s else "", "updated": s["updated"] if s else None})
        scored = [i for i in items if i["status"] not in (None, "na")]
        pts = sum(1.0 if i["status"] == "yes" else 0.5 if i["status"] == "partial" else 0 for i in scored)
        out[name] = {"title": cl["title"], "sub": cl["sub"], "items": items, "answered": sum(1 for i in items if i["status"]),
                     "score": round(pts / len(scored) * 100) if scored else None}
    return out


@router.put("/checklists/{cset}/{key}")
def put_check(cset: str, key: str, body: CheckIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    cl = ext_data.CHECKLISTS.get(cset)
    if not cl or key not in {i[0] for i in cl["items"]}:
        raise HTTPException(404, "Unknown checklist item.")
    conn.execute("INSERT OR REPLACE INTO checks (cset,ckey,status,note,updated,by) VALUES (?,?,?,?,?,?)", (cset, key, body.status, body.note, time.time(), actor(user)))
    conn.commit()
    _log(request, user, conn, "framework.checklist_item", f"{cset}/{key} -> {body.status}")
    return {"ok": True}


# --------------------------------------------------------------------- email
class EmailIn(BaseModel):
    domain: str = Field(min_length=4, max_length=253)


@router.post("/email/check")
def email_check(body: EmailIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    try:
        res = emailcheck.check(body.domain)
    except ValueError as e:
        raise HTTPException(422, str(e))
    _log(request, user, conn, "framework.email_check", f"{res['domain']} grade {res['grade']}")
    return res


# -------------------------------------------------- custom rules and ATT&CK
class RuleIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    source: Literal["", "web", "iot", "mail", "cloud", "network", "payments", "auth", "app"] = ""
    kind: str = Field(min_length=1, max_length=60, pattern=r"^[a-z0-9_.]+$")
    contains: str = Field(default="", max_length=80)
    threshold: int = Field(default=5, ge=1, le=1000)
    window: int = Field(default=60, ge=5, le=3600)
    group_by: Literal["ip", "actor"] = "ip"
    severity: int = Field(default=2, ge=1, le=3)
    tactic: str = Field(default="", max_length=40)
    technique: str = Field(default="", max_length=12, pattern=r"^(T\d{4}(\.\d{3})?)?$")
    enabled: bool = True


@router.get("/rules")
def rules(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    kinds = [r["kind"] for r in conn.execute("SELECT DISTINCT kind FROM events ORDER BY kind LIMIT 120")]
    return {"rules": sorted(customrules.fetch(conn), key=lambda r: -r["id"]), "known_kinds": kinds,
            "builtin": [{"id": k, "title": v["title"], "tactic": v["tactic"], "technique": v["tech"], "severity": v["sev"]} for k, v in siem.RULES.items()]}


@router.post("/rules")
def add_rule(body: RuleIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    cur = conn.execute("INSERT INTO custom_rules (name,source,kind,contains,threshold,window_s,group_by,severity,tactic,technique,enabled,created) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                       (body.name.strip(), body.source, body.kind, body.contains, body.threshold, body.window, body.group_by, body.severity, body.tactic, body.technique, int(body.enabled), time.time()))
    conn.commit()
    customrules.invalidate()
    _log(request, user, conn, "siem.rule_added", f"{body.name} ({body.kind} x{body.threshold}/{body.window}s)", "medium")
    return {"id": cur.lastrowid}


@router.delete("/rules/{rid}")
def del_rule(rid: int, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    conn.execute("DELETE FROM custom_rules WHERE id=?", (rid,))
    conn.commit()
    customrules.invalidate()
    _log(request, user, conn, "siem.rule_removed", str(rid), "medium")
    return {"ok": True}


@router.post("/rules/test")
def test_rule(body: RuleIn, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    evs = db.rows(conn, "SELECT id,ts,source,kind,actor,ip,msg FROM events ORDER BY id DESC LIMIT 5000")
    evs.reverse()
    return customrules.dry_run(body.model_dump(), evs)


@router.get("/attack")
def attack(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    counts = {r["technique"]: r["n"] for r in conn.execute("SELECT technique, COUNT(*) n FROM alerts WHERE technique IS NOT NULL GROUP BY technique")}
    by_tactic: dict = {}
    for rid, m in siem.RULES.items():
        t = by_tactic.setdefault(m["tactic"], {})
        e = t.setdefault(m["tech"], {"technique": m["tech"], "rules": [], "alerts": counts.get(m["tech"], 0)})
        e["rules"].append(m["title"])
    for r in customrules.fetch(conn, "WHERE enabled=1 AND technique != ''"):
        t = by_tactic.setdefault(r["tactic"] or "Custom", {})
        e = t.setdefault(r["technique"], {"technique": r["technique"], "rules": [], "alerts": counts.get(r["technique"], 0)})
        e["rules"].append(r["name"] + " (custom)")
    order = ["Initial Access", "Execution", "Persistence", "Privilege Escalation", "Credential Access", "Discovery", "Collection", "Exfiltration", "Impact"]
    cols = [{"tactic": t, "techniques": sorted(by_tactic[t].values(), key=lambda x: x["technique"])} for t in order + [x for x in by_tactic if x not in order] if t in by_tactic]
    return {"tactics": cols, "techniques_covered": sum(len(c["techniques"]) for c in cols),
            "note": "Only the techniques this SIEM has a rule for are shown. ATT&CK has several hundred, so this is coverage of a small, deliberately chosen subset."}


# --------------------------------------------------------------------- inbox
@router.get("/inbox")
def inbox(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    now, items = time.time(), []

    def add(kind, title, detail, level, link, due=None):
        items.append({"kind": kind, "title": title, "detail": detail, "level": level, "link": link, "due": due})

    for i in db.rows(conn, "SELECT * FROM incidents WHERE deleted IS NULL AND status != 'closed'"):
        for lab, dl, rep in (("CERT-In report", i["certin_deadline"], i["certin_reported"]), ("DPDP report", i["dpdp_deadline"], i["dpdp_reported"])):
            if dl and not rep:
                add("incident", f"{lab} for incident #{i['id']}", i["title"], "crit" if dl < now else "high" if dl - now < 6 * 3600 else "med", f"/incidents/{i['id']}", dl)
    for t in db.rows(conn, "SELECT * FROM tasks WHERE deleted IS NULL AND status != 'done' AND due IS NOT NULL AND due < ?", (now + 3 * DAY,)):
        add("task", t["title"], "Overdue" if t["due"] < now else "Due within 3 days", "high" if t["due"] < now else "med", "/framework/tasks", t["due"])
    for v in db.rows(conn, "SELECT * FROM vendors WHERE deleted IS NULL AND next_review IS NOT NULL AND next_review < ?", (now + 14 * DAY,)):
        add("vendor", f"Vendor review: {v['name']}", "Overdue" if v["next_review"] < now else "Due within 14 days", "med", "/assets", v["next_review"])
    for d in db.rows(conn, "SELECT * FROM dsr WHERE status NOT IN ('fulfilled','rejected') AND due < ?", (now + 5 * DAY,)):
        add("privacy", f"Data principal request #{d['id']} ({d['kind']})", "Overdue" if d["due"] < now else "Due within 5 days", "crit" if d["due"] < now else "high", "/privacy", d["due"])
    from . import selfcheck

    for c in selfcheck.report(conn)["checks"]:
        if c["status"] in ("warn", "fail"):
            add("check", c["title"], c["detail"], "high" if c["status"] == "fail" else "low", "/framework/selfchecks")
    for e in db.rows(conn, "SELECT * FROM exceptions WHERE status IN ('approved','pending') AND expires < ?", (now + 14 * DAY,)):
        add("exception", f"Exception expiring: {e['title']}", "Expired" if e["expires"] < now else "Expires within 14 days", "med", "/framework/treatment", e["expires"])
    for e in db.rows(conn, "SELECT * FROM exceptions WHERE status='pending'"):
        add("exception", f"Exception awaiting approval: {e['title']}", "Needs an administrator", "low", "/framework/treatment")
    for t in db.rows(conn, "SELECT * FROM treatments WHERE decision='accept' AND (approved_by='' OR expires < ?)", (now + 14 * DAY,)):
        add("risk", f"Risk acceptance {t['risk_id']}", "Awaiting approval" if not t["approved_by"] else "Expires soon or has expired", "med", "/framework/treatment", t["expires"])
    for p in db.rows(conn, "SELECT * FROM policies WHERE status='approved' AND review_by IS NOT NULL AND review_by < ?", (now + 30 * DAY,)):
        add("policy", f"Policy review due: {p['title']}", "Overdue" if p["review_by"] < now else "Due within 30 days", "low", "/framework/policies", p["review_by"])
    for r in db.rows(conn, "SELECT * FROM continuity WHERE last_test IS NULL OR last_test < ?", (now - 365 * DAY,)):
        add("continuity", f"Recovery test overdue: {r['system']}", "No test in the last 12 months", "med", "/framework/continuity")
    order = {"crit": 0, "high": 1, "med": 2, "low": 3}
    items.sort(key=lambda x: (order[x["level"]], x["due"] or 9e15))
    return {"items": items, "counts": {k: sum(1 for i in items if i["level"] == k) for k in order}}


# -------------------------------------------------------------------- search
@router.get("/search")
def search(q: str = "", user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    q = q.strip()[:60]
    if len(q) < 2:
        return {"results": []}
    ql, res = q.lower(), []
    for r in kb.RISKS:
        if ql in r["id"].lower() or ql in r["title"].lower():
            res.append({"kind": "Risk", "title": r["title"], "sub": r["id"], "link": "/framework/risks"})
    for c in kb.CONTROLS:
        if ql in c["id"].lower() or ql in c["title"].lower():
            res.append({"kind": "Control", "title": c["title"], "sub": c["id"], "link": "/framework/controls"})
    like = "%" + re.sub(r"([%_\\])", r"\\\1", q) + "%"
    for kind, sql, link in (
        ("Vendor", "SELECT name title, service sub FROM vendors WHERE deleted IS NULL AND (name LIKE ? ESCAPE '\\' OR service LIKE ? ESCAPE '\\') LIMIT 8", "/assets"),
        ("Asset", "SELECT name title, note sub FROM assets WHERE deleted IS NULL AND name LIKE ? ESCAPE '\\' LIMIT 8", "/assets"),
        ("Task", "SELECT title, status sub FROM tasks WHERE deleted IS NULL AND title LIKE ? ESCAPE '\\' LIMIT 8", "/framework/tasks"),
        ("Policy", "SELECT title, status sub FROM policies WHERE title LIKE ? ESCAPE '\\' LIMIT 8", "/framework/policies"),
        ("Incident", "SELECT title, 'Incident #' || id sub FROM incidents WHERE deleted IS NULL AND title LIKE ? ESCAPE '\\' LIMIT 8", "/incidents"),
        ("Vulnerability", "SELECT cve_id title, status sub FROM vuln_status WHERE cve_id LIKE ? ESCAPE '\\' LIMIT 8", "/vulns"),
    ):
        for r in conn.execute(sql, (like,) * sql.count("?")):
            res.append({"kind": kind, "title": r["title"], "sub": r["sub"], "link": link})
    return {"results": res[:40]}


# ------------------------------------------------------------------- summary
@router.get("/summary")
def summary(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    o = engine.overview(conn)
    if not o.get("org"):
        raise HTTPException(409, "Organisation not configured.")
    now = time.time()
    one = lambda sql, a=(): conn.execute(sql, a).fetchone()[0]
    cl = checklists(user, conn)
    tr = treatments(user, conn)["summary"]
    snaps = db.rows(conn, "SELECT ts, posture FROM snapshots ORDER BY ts")
    return {
        "org": o["org"], "generated": now, "posture": o["posture"], "maturity": o["maturity"], "residual_index": o["residual_index"],
        "risk_counts": o["risk_counts"], "compliance": o["compliance"], "compliance_total": o["compliance_total"], "assessed": o["assessed"], "controls_total": o["controls_total"],
        "top_risks": [{"id": r["id"], "title": r["title"], "band": r["band"], "live": r["live"]} for r in o["top_risks"]],
        "roadmap": [{"title": r["title"], "phase": r["phase"]} for r in o["roadmap_preview"]],
        "posture_change": round(snaps[-1]["posture"] - snaps[0]["posture"]) if len(snaps) > 1 else None,
        "operations": {"open_incidents": one("SELECT COUNT(*) FROM incidents WHERE deleted IS NULL AND status != 'closed'"), "open_alerts": one("SELECT COUNT(*) FROM alerts WHERE status IN ('new','ack')"),
                       "open_tasks": one("SELECT COUNT(*) FROM tasks WHERE deleted IS NULL AND status != 'done'"), "overdue_tasks": one("SELECT COUNT(*) FROM tasks WHERE deleted IS NULL AND status != 'done' AND due < ?", (now,)),
                       "high_risk_vendors": one("SELECT COUNT(*) FROM vendors WHERE deleted IS NULL AND criticality >= 4 AND (personal_data=1 AND breach_clause=0)"),
                       "overdue_requests": one("SELECT COUNT(*) FROM dsr WHERE status NOT IN ('fulfilled','rejected') AND due < ?", (now,)),
                       "untested_systems": one("SELECT COUNT(*) FROM continuity WHERE last_test IS NULL OR last_test < ?", (now - 365 * DAY,))},
        "treatment": tr, "checklists": {k: {"title": v["title"], "score": v["score"], "answered": v["answered"], "total": len(v["items"])} for k, v in cl.items()},
        "kpis": metrics.kpis(conn),
        "caveat": "Scores come from self-assessed answers, simulated and replayed security events, and a general-purpose legal knowledge base. Treat them as a planning aid, not as an audit result.",
    }


# ------------------------------------------------------- scheduled e-mail reports
class ScheduleIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    cadence: Literal["daily", "weekly", "monthly"] = "weekly"
    weekday: int = Field(default=0, ge=0, le=6)  # Monday = 0
    dom: int = Field(default=1, ge=1, le=28)
    hour: int = Field(default=8, ge=0, le=23)
    recipients: list[str] = Field(min_length=1, max_length=10)
    enabled: bool = True


def _recipients(body_list):
    try:
        return scheduler.clean_recipients(body_list)
    except ValueError as e:
        raise HTTPException(422, str(e))


@router.get("/report-schedules")
def report_schedules(user=Depends(require("admin")), conn=Depends(db.get_conn)):
    from . import notify

    rows = db.rows(conn, "SELECT * FROM report_schedules ORDER BY id")
    for r in rows:
        r["recipients"] = [x for x in r["recipients"].split(",") if x]
    return {"schedules": rows, "log": db.rows(conn, "SELECT * FROM report_log ORDER BY id DESC LIMIT 30"),
            "smtp_configured": bool(notify.load(conn)["smtp_host"]), "timezone": time.strftime("%Z"), "server_time": time.time()}


@router.post("/report-schedules")
def add_schedule(body: ScheduleIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    rec = _recipients(body.recipients)
    nxt = scheduler.next_run(body.cadence, body.weekday, body.dom, body.hour, time.time())
    cur = conn.execute("INSERT INTO report_schedules (name,cadence,weekday,dom,hour,recipients,enabled,next_run,created,by) VALUES (?,?,?,?,?,?,?,?,?,?)",
                       (body.name.strip(), body.cadence, body.weekday, body.dom, body.hour, ",".join(rec), int(body.enabled), nxt, time.time(), actor(user)))
    conn.commit()
    _log(request, user, conn, "report.schedule_created", f"{body.name[:60]} {body.cadence} to {len(rec)} recipient(s)", "medium")
    return {"id": cur.lastrowid, "next_run": nxt}


@router.put("/report-schedules/{sid}")
def put_schedule(sid: int, body: ScheduleIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    rec = _recipients(body.recipients)
    nxt = scheduler.next_run(body.cadence, body.weekday, body.dom, body.hour, time.time())
    if not conn.execute("UPDATE report_schedules SET name=?,cadence=?,weekday=?,dom=?,hour=?,recipients=?,enabled=?,next_run=? WHERE id=?",
                        (body.name.strip(), body.cadence, body.weekday, body.dom, body.hour, ",".join(rec), int(body.enabled), nxt, sid)).rowcount:
        raise HTTPException(404, "No such schedule.")
    conn.commit()
    _log(request, user, conn, "report.schedule_updated", f"schedule {sid}", "medium")
    return {"ok": True, "next_run": nxt}


@router.delete("/report-schedules/{sid}")
def del_schedule(sid: int, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    conn.execute("DELETE FROM report_log WHERE schedule_id=?", (sid,))
    conn.execute("DELETE FROM report_schedules WHERE id=?", (sid,))
    conn.commit()
    _log(request, user, conn, "report.schedule_deleted", f"schedule {sid}", "medium")
    return {"ok": True}


@router.post("/report-schedules/{sid}/send")
def send_schedule_now(sid: int, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    s = db.one(conn, "SELECT * FROM report_schedules WHERE id=?", (sid,))
    if not s:
        raise HTTPException(404, "No such schedule.")
    if s["last_run"] and time.time() - s["last_run"] < scheduler.MIN_GAP:
        raise HTTPException(429, "That report was sent a moment ago. Wait a minute before sending it again.")
    res = scheduler.deliver(conn, s, manual=True)
    scheduler.record(conn, sid, res)
    _log(request, user, conn, "report.sent_now", f"schedule {sid}: {res['detail'][:100]}", "low")
    return res


# ---------------------------------------------------------------- AI legal assistant
class AiSettings(BaseModel):
    enabled: Optional[bool] = None
    guard: Optional[bool] = None
    model: Optional[str] = None
    api_key: Optional[str] = Field(default=None, max_length=200)


class AskAi(BaseModel):
    q: str = Field(min_length=3, max_length=ai.MAX_Q)


@router.get("/ai/status")
def ai_status(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    return ai.public(conn)


@router.put("/ai/settings")
def ai_settings(body: AiSettings, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    try:
        ai.save(conn, body.model_dump(exclude_none=True))
    except ValueError as e:
        raise HTTPException(422, str(e))
    _log(request, user, conn, "admin.ai_settings", "key replaced" if body.api_key else "settings changed", "high" if body.api_key else "medium")
    return ai.public(conn)


@router.post("/ai/test")
def ai_test(request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    cfg = ai.load(conn)
    if not cfg["api_key"]:
        raise HTTPException(409, "Add an API key first.")
    try:
        model = ai.test_connection(cfg)
    except RuntimeError as e:
        raise HTTPException(502, str(e))
    return {"ok": True, "model": model}


@router.post("/legal/ai")
def legal_ai(body: AskAi, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    cfg = ai.load(conn)
    if not (cfg["enabled"] and cfg["api_key"]):
        raise HTTPException(409, "The AI assistant is not turned on. An administrator can enable it in Settings.")
    uid = str(user["id"])
    if not (bus.allow(f"ai:m:{uid}", 12, 60) and bus.allow(f"ai:d:{uid}", 300, 86400)):
        raise HTTPException(429, "Too many questions. Wait a minute and try again.")
    res = ai.answer(cfg, body.q)
    # metadata only: the question text is not written to the audit trail
    _log(request, user, conn, "framework.ai_legal_query", f"mode={res['mode']} sources={len(res['sources'])} redactions={res['redactions']} invented={res.get('invented_citations', 0)}", "info")
    return res
