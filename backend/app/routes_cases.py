"""Case workspaces and hash lookups. See cases.py and intel.py."""
import time
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from . import audit, cases, db, demo_samples, intel, uploads
from .routes_data import _who, record_infected
from .security import actor, ip_of, require

router = APIRouter(prefix="/api", tags=["cases"])


def _case(conn, cid: int) -> dict:
    c = cases.get(conn, cid)
    if not c:
        raise HTTPException(404, "Case not found.")
    return c


class CaseIn(BaseModel):
    kind: Literal["wannacry", "emotet", "mirai", "other"]
    title: str = Field(default="", max_length=120)


@router.get("/cases")
def list_cases(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    return {"cases": cases.listing(conn), "kinds": demo_samples.KINDS}


@router.post("/cases")
def create_case(body: CaseIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    cid = cases.create(conn, body.kind, body.title, _who(user))
    audit.log("case.created", "info", f"case {cid} ({body.kind})", actor(user), ip_of(request), conn=conn)
    return {"id": cid}


@router.get("/cases/{cid}")
def get_case(cid: int, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    return cases.workspace(conn, _case(conn, cid))


@router.post("/cases/{cid}/start")
def start_case(cid: int, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    """Send this case's synthetic events to the SIEM. The rule fires, an alert is raised and an incident opens with its legal clocks."""
    c = _case(conn, cid)
    try:
        return cases.start(conn, c, _who(user))
    except ValueError as e:
        raise HTTPException(409, str(e))
    except RuntimeError as e:
        raise HTTPException(504, str(e))


class Detection(BaseModel):
    name: str = Field(default="", max_length=120)
    signature: str = Field(max_length=80)
    sha256: str = Field(default="", max_length=64)


class LabIn(BaseModel):
    sh: Literal["ps", "cmd", "bash", ""] = ""
    command: str = Field(default="", max_length=300)
    world: Optional[dict] = None
    done: dict[str, str] = Field(default_factory=dict, max_length=40)  # objective id -> its wording
    detections: list[Detection] = Field(default_factory=list, max_length=5)


@router.post("/cases/{cid}/lab")
def save_lab(cid: int, body: LabIn, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    """Record a lab command that changed something: the lab state, newly met objectives, and any scanner detection."""
    c = _case(conn, cid)
    try:
        return cases.record_lab(conn, c, _who(user), sh=body.sh, command=body.command, world=body.world, done=body.done, detections=[d.model_dump() for d in body.detections])
    except ValueError as e:
        raise HTTPException(422, str(e))


@router.post("/cases/{cid}/lab/reset")
def reset_lab(cid: int, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    cases.reset_lab(conn, _case(conn, cid), _who(user))
    return {"ok": True}


class CasePatch(BaseModel):
    notes: Optional[str] = Field(default=None, max_length=4000)
    status: Optional[Literal["open", "closed"]] = None
    title: Optional[str] = Field(default=None, min_length=1, max_length=120)


@router.patch("/cases/{cid}")
def patch_case(cid: int, body: CasePatch, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    c = _case(conn, cid)
    for col in ("notes", "status", "title"):
        v = getattr(body, col)
        if v is not None:
            conn.execute(f"UPDATE cases SET {col}=? WHERE id=?", (v, cid))
    conn.commit()
    if body.status and body.status != c["status"]:
        cases.note(conn, cid, "case", f"Case {body.status}.", by=_who(user))
        audit.log("case.status", "info", f"case {cid} {body.status}", actor(user), ip_of(request), conn=conn)
    return cases.workspace(conn, _case(conn, cid))


@router.delete("/cases/{cid}")
def delete_case(cid: int, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    _case(conn, cid)
    conn.execute("UPDATE cases SET deleted=? WHERE id=?", (time.time(), cid))
    conn.commit()
    audit.log("case.deleted", "medium", f"case {cid}", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


@router.post("/cases/{cid}/scanner-test")
def scanner_test(cid: int, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    """Send the EICAR antivirus test string through the real scanner. It is built on the server, so no test file is saved on anyone's computer."""
    c = _case(conn, cid)
    if not c["incident_id"]:
        raise HTTPException(409, "Start the incident first.")
    if uploads.scanner() == "none":
        raise HTTPException(409, "No scanner is connected. Start the stack with the scan profile (docker compose --profile scan up) and set CLAMAV_HOST=clamav.")
    data = demo_samples.EICAR.encode("ascii")
    try:
        uploads.scan(data)
    except uploads.Infected as e:
        record_infected(conn, request, user, c["incident_id"], "eicar-test.txt", data, e)
        return {"result": "blocked", "signature": e.signature}
    except uploads.Rejected as e:
        raise HTTPException(422, str(e))
    return {"result": "clean"}


# ----------------------------------------------------------------------- hash lookups
@router.get("/intel/status")
def intel_status(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    return intel.status(conn)


class KeyIn(BaseModel):
    api_key: str = Field(default="", max_length=80)


@router.put("/intel/settings")
def intel_settings(body: KeyIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    try:
        intel.set_key(conn, body.api_key)
    except ValueError as e:
        raise HTTPException(422, str(e))
    audit.log("settings.virustotal_key", "medium", "VirusTotal key " + ("set" if body.api_key.strip() else "removed"), actor(user), ip_of(request), conn=conn)
    return intel.status(conn)


@router.get("/intel/hash/{h}")
def intel_hash(h: str, request: Request, refresh: bool = False, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    """Look a hash up on VirusTotal from the server. Only the hash leaves; the answer is cached and the live calls are rate limited."""
    try:
        out = intel.lookup(conn, h, refresh=refresh)
    except intel.LookupError_ as e:
        raise HTTPException(e.status, str(e))
    if out.get("configured") and not out.get("cached"):
        audit.log("intel.lookup", "info", f"VirusTotal lookup {h[:16]}", actor(user), ip_of(request), conn=conn)
    return out
