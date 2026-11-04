import json
import time
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from . import audit, db, engine, kb, siem
from .security import actor, ip_of, require

router = APIRouter(prefix="/api", tags=["framework"])


def _org(conn):
    org = engine.get_org(conn)
    if not org:
        raise HTTPException(409, "Organisation not configured.")
    return org


@router.get("/meta")
def meta(user=Depends(require("viewer"))):
    return {"tags": kb.TAGS, "profiles": kb.PROFILES, "domains": kb.DOMAINS, "levels": kb.LEVELS, "maturity": kb.MATURITY,
            "scenarios": {k: v[0] for k, v in siem.SCENARIOS.items()}, "rules": {k: {"title": v["title"], "tactic": v["tactic"], "tech": v["tech"], "action": v["action"]} for k, v in siem.RULES.items()}}


class OrgIn(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    kind: Literal["college", "retailer", "clinic"]
    tags: list[str] = Field(max_length=20)


@router.get("/org")
def get_org(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    return _org(conn)


@router.put("/org")
def put_org(body: OrgIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    if not set(body.tags) <= set(kb.TAGS):
        raise HTTPException(422, "Unknown profile tag.")
    conn.execute("UPDATE org SET name=?, kind=?, tags=? WHERE id=1", (body.name.strip(), body.kind, json.dumps(sorted(set(body.tags)))))
    conn.commit()
    audit.log("framework.org_updated", "low", f"{body.kind}, {len(body.tags)} tags", actor(user), ip_of(request), conn=conn)
    return _org(conn)


@router.get("/overview")
def overview(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    return engine.overview(conn)


@router.get("/risks")
def risks(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    org = _org(conn)
    return engine.risk_rows(conn, org["tags"], engine.get_levels(conn))


class RiskPatch(BaseModel):
    likelihood: Optional[int] = Field(default=None, ge=1, le=5)
    impact: Optional[int] = Field(default=None, ge=1, le=5)
    status: Optional[Literal["open", "mitigating", "accepted", "closed"]] = None
    owner: Optional[str] = Field(default=None, max_length=60)
    note: Optional[str] = Field(default=None, max_length=500)


@router.patch("/risks/{risk_id}")
def patch_risk(risk_id: str, body: RiskPatch, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    if risk_id not in kb.RISK_INDEX:
        raise HTTPException(404, "Unknown risk.")
    cur = db.one(conn, "SELECT * FROM risk_overrides WHERE risk_id=?", (risk_id,)) or {"likelihood": None, "impact": None, "status": "open", "owner": "", "note": ""}
    cur.update({k: v for k, v in body.model_dump().items() if v is not None})
    conn.execute("INSERT OR REPLACE INTO risk_overrides VALUES (?,?,?,?,?,?)", (risk_id, cur["likelihood"], cur["impact"], cur["status"], cur["owner"], cur["note"]))
    conn.commit()
    audit.log("framework.risk_updated", "low", f"{risk_id} -> {body.model_dump(exclude_none=True)}", actor(user), ip_of(request), conn=conn)
    org = _org(conn)
    return next(r for r in engine.risk_rows(conn, org["tags"], engine.get_levels(conn)) if r["id"] == risk_id)


@router.get("/controls")
def controls(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    org = _org(conn)
    ids = engine.applicable_control_ids(org["tags"])
    answers = {r["control_id"]: r for r in db.rows(conn, "SELECT * FROM answers")}
    flags = engine.answer_flags(conn)
    risks_ = engine.risk_rows(conn, org["tags"], engine.get_levels(conn))
    out = []
    for c in kb.CONTROLS:
        if c["id"] not in ids:
            continue
        a = answers.get(c["id"])
        f = flags.get(c["id"], {})
        out.append({**c, "level": a["level"] if a else None, "note": a["note"] if a else "", "evidence": a["evidence"] if a else "",
                    "reviewed_by": a["reviewed_by"] if a else "", "updated": a["updated"] if a else None, "updated_by": a["updated_by"] if a else "",
                    "capped": f.get("capped", False), "no_evidence": f.get("no_evidence", False), "stale": f.get("stale", False),
                    "risks": [r["id"] for r in risks_ if c["id"] in r["controls"]],
                    "laws": [x["id"] for x in engine.applicable_laws(org["tags"]) if c["id"] in x["controls"]]})
    return out


class AnswerIn(BaseModel):
    level: int = Field(ge=0, le=4)
    note: str = Field(default="", max_length=500)
    evidence: str = Field(default="", max_length=500)


@router.put("/controls/{control_id}")
def put_control(control_id: str, body: AnswerIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    if control_id not in kb.CONTROL_INDEX:
        raise HTTPException(404, "Unknown control.")
    old = db.one(conn, "SELECT evidence, reviewed_by, level FROM answers WHERE control_id=?", (control_id,))
    evidence = body.evidence if body.evidence else (old["evidence"] if old else "")
    reviewed = old["reviewed_by"] if old and old["level"] == body.level else ""  # a new rating needs a new sign-off
    conn.execute("INSERT OR REPLACE INTO answers (control_id, level, note, updated, updated_by, evidence, reviewed_by) VALUES (?,?,?,?,?,?,?)",
                 (control_id, body.level, body.note, time.time(), user["username"], evidence, reviewed))
    conn.commit()
    audit.log("framework.control_assessed", "info", f"{control_id} level {body.level}", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


@router.post("/controls/{control_id}/verify")
def verify_control(control_id: str, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    """Four-eyes sign-off: a second person confirms the rating, which lifts the evidence cap."""
    a = db.one(conn, "SELECT * FROM answers WHERE control_id=?", (control_id,))
    if not a:
        raise HTTPException(404, "Control has not been assessed.")
    if a["updated_by"] == user["username"]:
        raise HTTPException(409, "A different person must verify this rating.")
    conn.execute("UPDATE answers SET reviewed_by=? WHERE control_id=?", (user["username"], control_id))
    conn.commit()
    audit.log("framework.control_verified", "low", f"{control_id} verified", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


@router.get("/compliance")
def compliance(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    org = _org(conn)
    levels = engine.get_levels(conn)
    rows = engine.compliance_rows(org["tags"], levels)
    for r in rows:
        r["control_detail"] = [{"id": c, "title": kb.CONTROL_INDEX[c]["title"], "level": levels.get(c)} for c in r["controls"]]
    return rows


@router.get("/roadmap")
def roadmap(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    org = _org(conn)
    levels = engine.get_levels(conn)
    return engine.roadmap(engine.risk_rows(conn, org["tags"], levels), org["tags"], levels)


@router.get("/procedures")
def procedures(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    org = _org(conn)
    levels = engine.get_levels(conn)
    out = []
    for p in kb.PROCEDURES:
        out.append({**p, "org": org["name"],
                    "control_detail": [{"id": c, "title": kb.CONTROL_INDEX[c]["title"], "level": levels.get(c)} for c in p["controls"]],
                    "law_detail": [{"id": x, "law": kb.LAW_INDEX[x]["law"], "ref": kb.LAW_INDEX[x]["ref"]} for x in p["laws"]],
                    "applies": all(x in {l["id"] for l in engine.applicable_laws(org["tags"])} for x in p["laws"]) if p["laws"] else True})
    return out
