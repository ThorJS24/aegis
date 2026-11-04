"""Live feed, presence, scheduled self-checks, the guided attack demo and the optional public status page."""
import asyncio
import hashlib
import hmac
import json
import re
import secrets
import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from . import audit, db, engine, live, selfcheck, story
from .security import actor, ip_of, require

router = APIRouter(prefix="/api", tags=["live"])


def _log(request, user, conn, event, detail, sev="low"):
    audit.log(event, sev, detail, actor(user), ip_of(request), conn=conn)


# ============================================================ live feed
def _since(last_id: int):
    c = db.connect()
    try:
        return live.since(c, last_id)
    finally:
        c.close()


def _cursor() -> int:
    c = db.connect()
    try:
        return live.latest(c)
    finally:
        c.close()


@router.get("/live/stream")
async def live_stream(request: Request, user=Depends(require("viewer"))):
    """Server-sent events: one `live` event per change anyone makes. A browser that reconnects simply picks up from 'now'."""
    loop = asyncio.get_running_loop()

    async def gen():
        last = await loop.run_in_executor(None, _cursor)
        yield f"retry: 3000\n\nevent: hello\ndata: {json.dumps({'cursor': last})}\n\n"
        beat = 0
        while True:
            if await request.is_disconnected():
                break
            for r in await loop.run_in_executor(None, _since, last):
                last = r["id"]
                yield f"event: live\ndata: {json.dumps({'id': r['id'], 'kind': r['kind'], **r['payload']})}\n\n"
            beat += 1
            if beat % 20 == 0:
                yield ": keep-alive\n\n"
            await asyncio.sleep(1)

    return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ============================================================ presence
RESOURCE = re.compile(r"^(incident|vendor|asset|task):\d{1,9}$")


class PresenceIn(BaseModel):
    resource: str = Field(max_length=40, pattern=r"^(incident|vendor|asset|task):\d{1,9}$")
    editing: bool = False


@router.post("/presence")
def presence(body: PresenceIn, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    return {"others": live.beat(conn, user["id"], body.resource, body.editing)}


@router.delete("/presence")
def presence_leave(resource: str, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    if not RESOURCE.match(resource):
        raise HTTPException(422, "Unknown resource.")
    live.leave(conn, user["id"], resource)
    return {"ok": True}


# ============================================================ self-checks
@router.get("/selfchecks")
def selfchecks(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    return selfcheck.report(conn)


@router.post("/selfchecks/run")
def selfchecks_run(request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    res = selfcheck.run(conn)
    _log(request, user, conn, "framework.selfchecks_run", f"{res['counts']}")
    live.publish("selfcheck", {"counts": res["counts"], "text": f"{res['counts']['fail']} failing, {res['counts']['warn']} warning"})
    return res


# ============================================================ guided demo
@router.post("/demo/story")
def story_start(request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    if not story.start(user["username"]):
        raise HTTPException(409, "The demo is already running.")
    _log(request, user, conn, "siem.demo_story_started", "guided attack demo")
    return story.status()


@router.get("/demo/story")
def story_status(user=Depends(require("viewer"))):
    return story.status()


# ============================================================ public status page
class StatusIn(BaseModel):
    enabled: bool
    show_org: bool = False


def _cfg(conn) -> dict:
    r = conn.execute("SELECT value FROM settings WHERE key='status_page'").fetchone()
    base = {"enabled": False, "show_org": False, "token_hash": "", "created": None}
    return {**base, **(json.loads(r["value"]) if r else {})}


def _save(conn, cfg: dict) -> None:
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('status_page', ?)", (json.dumps(cfg),))
    conn.commit()


def _new_token(cfg: dict) -> str:
    token = "aegst_" + secrets.token_urlsafe(24)
    cfg.update(token_hash=hashlib.sha256(token.encode()).hexdigest(), created=time.time())
    return token


@router.get("/status-page")
def status_page_admin(user=Depends(require("admin")), conn=Depends(db.get_conn)):
    c = _cfg(conn)
    return {"enabled": c["enabled"], "show_org": c["show_org"], "has_link": bool(c["token_hash"]), "created": c["created"]}


@router.put("/status-page")
def status_page_set(body: StatusIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    """Turn the public page on or off. Turning it on for the first time creates the secret link, which is shown once."""
    c = _cfg(conn)
    token = None
    if body.enabled and not c["token_hash"]:
        token = _new_token(c)
    c.update(enabled=body.enabled, show_org=body.show_org)
    _save(conn, c)
    _log(request, user, conn, "admin.status_page_changed", f"enabled={body.enabled} show_org={body.show_org}", "medium")
    return {"enabled": c["enabled"], "show_org": c["show_org"], "has_link": bool(c["token_hash"]), "created": c["created"], "token": token}


@router.post("/status-page/rotate")
def status_page_rotate(request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    """A new secret link; the old one stops working at once. Use it if the link was shared more widely than intended."""
    c = _cfg(conn)
    token = _new_token(c)
    _save(conn, c)
    _log(request, user, conn, "admin.status_page_link_rotated", "public status link replaced", "medium")
    return {"enabled": c["enabled"], "show_org": c["show_org"], "has_link": True, "created": c["created"], "token": token}


@router.get("/public/status/{token}")
def public_status(token: str, response: Response, conn=Depends(db.get_conn)):
    """No sign-in. Anyone with the secret link sees a coarse summary, and nothing that names a person, a system or a record."""
    c = _cfg(conn)
    ok = c["enabled"] and c["token_hash"] and hmac.compare_digest(hashlib.sha256(token.encode()).hexdigest(), c["token_hash"])
    if not ok:
        raise HTTPException(404, "Not found.")  # the same answer for a wrong link and for a page that is switched off
    o = engine.overview(conn)
    if not o.get("org"):
        raise HTTPException(404, "Not found.")
    checks = selfcheck.report(conn)["counts"]
    open_inc = conn.execute("SELECT COUNT(*) FROM incidents WHERE deleted IS NULL AND status != 'closed'").fetchone()[0]
    chain = audit.verify_chain(conn, full=False)["ok"]
    posture = int(round(o["posture"] / 5.0) * 5)
    state = "incident" if open_inc else "attention" if checks["fail"] or not chain else "clear"
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Robots-Tag"] = "noindex, nofollow"
    return {
        "organisation": o["org"]["name"] if c["show_org"] else None, "generated": time.time(), "state": state,
        "posture": posture, "band": "strong" if posture >= 70 else "moderate" if posture >= 40 else "needs work",
        "maturity_level": o["maturity"]["level"], "assessed_pct": int(round(100 * o["assessed"] / max(1, o["controls_total"]) / 5.0) * 5),
        "incident_in_progress": bool(open_inc), "checks": {"passing": checks["pass"], "attention": checks["warn"] + checks["fail"], "total": sum(checks.values())},
        "audit_trail_intact": chain,
        "note": "A summary for people who need reassurance, not detail. Figures are rounded; nothing here names a person, system or record.",
    }
