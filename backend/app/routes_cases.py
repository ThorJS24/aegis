"""Case workspaces and hash lookups. See cases.py and intel.py."""
import hashlib
import io
import json
import time
import zipfile
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from . import audit, cases, crypto, db, demo_samples, integrations, intel, uploads
from .routes_data import _who, record_infected
from .security import actor, ip_of, require

router = APIRouter(prefix="/api", tags=["cases"])
NL = chr(10)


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


class ReportIn(BaseModel):
    markdown: str = Field(min_length=20, max_length=400_000)


@router.post("/cases/{cid}/report/sign")
def sign_report(cid: int, body: ReportIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    """Seal a case write-up: the server signs who asked, when, which case and the SHA-256 of the text with the same Ed25519 key as the main report.
    The package holds the text, the signature, the public key and the steps to check it offline. It proves the text is unchanged since it was
    signed and by whom; it does not vouch that the analysis is right."""
    c = _case(conn, cid)
    text = body.markdown.encode("utf-8")
    seal = {"case_id": c["id"], "case_title": c["title"], "signed_by": _who(user), "signed_at": time.time(), "markdown_sha256": hashlib.sha256(text).hexdigest()}
    canonical = json.dumps(seal, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode()).hexdigest()
    signature = crypto.sign(digest.encode())
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("case-report.md", text)
        z.writestr("seal.json", canonical)
        z.writestr("signature.json", json.dumps({"algorithm": "Ed25519", "signed": "SHA-256 hex digest of seal.json (as UTF-8 text)", "digest": digest, "signature": signature, "key_fingerprint": crypto.key_fingerprint()}, indent=2))
        z.writestr("public-key.pem", crypto.public_key_pem())
        z.writestr("VERIFY.txt", NL.join([
            "1. SHA-256 of case-report.md must equal markdown_sha256 inside seal.json.",
            "2. SHA-256 of seal.json (UTF-8 text) must equal the digest in signature.json.",
            "3. The Ed25519 signature (base64url) must verify over the digest text using public-key.pem.",
            "Any change to the report, the seal, the digest or the signature makes a step fail.", ""]))
    audit.log("case.report_signed", "info", f"case {cid} report sha256={seal['markdown_sha256'][:16]}", actor(user), ip_of(request), conn=conn)
    return Response(buf.getvalue(), media_type="application/zip", headers={"Content-Disposition": f'attachment; filename="aegis-case-{cid}-signed.zip"', "Cache-Control": "no-store"})


# ----------------------------------------------------------------------- integrations (free API keys) and the lookups built on them
@router.get("/integrations")
def integrations_status(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    """Every outside service: what it does, whether a key is set (and where from), how much of its allowance is spent, whether it answers."""
    return {"services": integrations.status(conn, admin=user["role"] == "admin")}


class KeyIn(BaseModel):
    api_key: str = Field(min_length=1, max_length=200)


@router.put("/integrations/{provider}")
def integration_set(provider: str, body: KeyIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    if provider not in integrations.PROVIDERS:
        raise HTTPException(404, "Unknown service.")
    try:
        integrations.set_key(conn, provider, body.api_key)
    except ValueError as e:
        raise HTTPException(422, str(e))
    audit.log("settings.integration_key", "medium", f"{provider} key saved", actor(user), ip_of(request), conn=conn)
    return {"services": integrations.status(conn, admin=True)}


@router.delete("/integrations/{provider}")
def integration_remove(provider: str, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    if provider not in integrations.PROVIDERS:
        raise HTTPException(404, "Unknown service.")
    try:
        integrations.remove_key(conn, provider)
    except ValueError as e:
        raise HTTPException(409, str(e))
    audit.log("settings.integration_key", "medium", f"{provider} key removed", actor(user), ip_of(request), conn=conn)
    return {"services": integrations.status(conn, admin=True)}


@router.post("/integrations/{provider}/test")
def integration_test(provider: str, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    """Ping the service with its key: the cheapest question it can answer. It counts against the service's allowance."""
    if provider not in integrations.PROVIDERS:
        raise HTTPException(404, "Unknown service.")
    try:
        out = integrations.test(conn, provider)
    except integrations.LookupError_ as e:
        raise HTTPException(e.status, str(e))
    audit.log("settings.integration_test", "info", f"{provider}: {'ok' if out['ok'] else 'failed'}", actor(user), ip_of(request), conn=conn)
    return out


@router.get("/intel/cached/{h}")
def intel_cached(h: str, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    """What the server already knows about a hash (VirusTotal at the top level, the other sources under `others`). Never calls out, so anyone who can read a case can read it into a report."""
    try:
        h = intel.valid(h)
    except intel.LookupError_ as e:
        raise HTTPException(e.status, str(e))
    return {**(intel.cached(conn, h) or {"found": None}), "others": integrations.cached_all(conn, h)}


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


@router.get("/intel/more/{h}")
def intel_more(h: str, refresh: bool = False, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    """The same hash on the other configured sources (MalwareBazaar, OTX). One source failing does not hide the others."""
    try:
        h = integrations.valid_hash(h)
    except integrations.LookupError_ as e:
        raise HTTPException(e.status, str(e))
    out = {}
    for name, fn in (("abusech", integrations.malwarebazaar), ("otx", integrations.otx_hash)):
        if not integrations.api_key(conn, name)[0]:
            out[name] = {"configured": False}
            continue
        try:
            out[name] = {"configured": True, **fn(conn, h, refresh)}
        except integrations.LookupError_ as e:
            out[name] = {"configured": True, "error": str(e), "status": e.status}
    return out


@router.get("/intel/ip/{ip}")
def intel_ip(ip: str, refresh: bool = False, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    """AbuseIPDB's view of a public address. Private and reserved addresses are refused before anything is sent."""
    try:
        return {"configured": True, **integrations.ip_reputation(conn, ip, refresh)}
    except integrations.LookupError_ as e:
        if e.status == 409:
            return {"configured": False}
        raise HTTPException(e.status, str(e))
