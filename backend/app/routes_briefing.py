"""Briefings: audience-specific public pages (admin builds them) and saved points in time to compare against."""
import hashlib
import hmac
import json
import secrets
import time
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from . import audit, briefing, db
from .security import actor, ip_of, require

router = APIRouter(prefix="/api/briefings", tags=["briefings"])
public = APIRouter(prefix="/api/public", tags=["public"])
DAY = 86400
MAX_PAGES, MAX_POINTS = 12, 30


def _log(request, user, conn, event, detail, sev="medium"):
    audit.log(event, sev, detail, actor(user), ip_of(request), conn=conn)


def _row(r) -> dict:
    return {"id": r["id"], "name": r["name"], "audience": r["audience"], "enabled": bool(r["enabled"]), "has_link": bool(r["token_hash"]), "config": briefing.clean_config(json.loads(r["config"] or "{}")),
            "expires": r["expires"], "created": r["created"], "updated": r["updated"], "views": r["views"], "last_view": r["last_view"]}


def _get(conn, bid: int):
    r = conn.execute("SELECT * FROM briefings WHERE id=?", (bid,)).fetchone()
    if not r:
        raise HTTPException(404, "That page does not exist.")
    return r


def _token() -> tuple:
    t = "aegbr_" + secrets.token_urlsafe(24)
    return t, hashlib.sha256(t.encode()).hexdigest()


class PageIn(BaseModel):
    name: str = Field(min_length=1, max_length=60)
    audience: str = "registrar"


class ConfigIn(BaseModel):
    title: str = Field(default="", max_length=80)
    prepared_for: str = Field(default="", max_length=80)
    message: str = Field(default="", max_length=600)
    show_org: bool = True
    target: Optional[int] = Field(default=None, ge=1, le=100)
    sections: dict = {}
    points: list[int] = Field(default_factory=list, max_length=8)
    compare: bool = True
    layout: str = "report"
    rag: dict = {}
    components: dict = {}
    steps: list[dict] = Field(default_factory=list, max_length=8)
    attest: list[dict] = Field(default_factory=list, max_length=10)
    faq: list[dict] = Field(default_factory=list, max_length=6)
    contact: dict = {}
    next_review: str = Field(default="", max_length=30)


class PageUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=60)
    enabled: Optional[bool] = None
    expires_in_days: Optional[int] = Field(default=None, ge=0, le=365)  # 0 = never
    config: Optional[ConfigIn] = None


@router.get("/catalogue")
def catalogue(user=Depends(require("admin"))):
    return {"sections": [{**x, "views": [{"id": i, "label": l, "about": a} for i, l, a in briefing.VIEWS.get(x["id"], [])]} for x in briefing.SECTIONS], "layouts": briefing.LAYOUTS, "components": briefing.COMPONENTS, "details": [{"id": "exact", "label": "Exact", "about": "Figures as they are."}, {"id": "rounded", "label": "Rounded", "about": "Percentages to the nearest 5; counts as ranges."},
                                                    {"id": "band", "label": "Band only", "about": "Just strong, moderate or needs work."}],
            "presets": [{"id": k, "label": v["label"], "about": v["about"], "config": briefing.default_config(k)} for k, v in briefing.PRESETS.items()]}


@router.get("")
def pages(user=Depends(require("admin")), conn=Depends(db.get_conn)):
    return {"pages": [_row(r) for r in conn.execute("SELECT * FROM briefings ORDER BY id").fetchall()]}


@router.post("")
def create(body: PageIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    if conn.execute("SELECT COUNT(*) FROM briefings").fetchone()[0] >= MAX_PAGES:
        raise HTTPException(409, f"At most {MAX_PAGES} pages. Delete one you no longer need.")
    aud = body.audience if body.audience in briefing.PRESETS else "registrar"
    now = time.time()
    cur = conn.execute("INSERT INTO briefings (name, audience, token_hash, enabled, config, expires, created, updated, views) VALUES (?,?,?,?,?,?,?,?,0)",
                       (body.name.strip(), aud, "", 0, json.dumps(briefing.default_config(aud)), None, now, now))
    conn.commit()
    _log(request, user, conn, "briefing.created", f"page {cur.lastrowid} for {aud}")
    return _row(_get(conn, cur.lastrowid))


@router.put("/{bid}")
def update(bid: int, body: PageUpdate, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    r = _get(conn, bid)
    token, sets, args = None, [], []
    if body.name is not None:
        sets.append("name=?"); args.append(body.name.strip())
    if body.config is not None:
        cfg = briefing.clean_config(body.config.model_dump())
        ok = {p["id"] for p in conn.execute("SELECT id FROM briefing_points").fetchall()}
        cfg["points"] = [p for p in cfg["points"] if p in ok]
        sets.append("config=?"); args.append(json.dumps(cfg))
    if body.expires_in_days is not None:
        sets.append("expires=?"); args.append(time.time() + body.expires_in_days * DAY if body.expires_in_days else None)
    if body.enabled is not None:
        sets.append("enabled=?"); args.append(1 if body.enabled else 0)
        if body.enabled and not r["token_hash"]:
            token, h = _token()
            sets.append("token_hash=?"); args.append(h)
    if sets:
        conn.execute(f"UPDATE briefings SET {', '.join(sets)}, updated=? WHERE id=?", (*args, time.time(), bid))
        conn.commit()
        _log(request, user, conn, "briefing.updated", f"page {bid}: " + ", ".join(s.split("=")[0] for s in sets) + (f" enabled={body.enabled}" if body.enabled is not None else ""))
    return {**_row(_get(conn, bid)), "token": token}


@router.post("/{bid}/rotate")
def rotate(bid: int, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    """A new secret link; the old one stops at once. The link is shown this once."""
    _get(conn, bid)
    token, h = _token()
    conn.execute("UPDATE briefings SET token_hash=?, updated=? WHERE id=?", (h, time.time(), bid))
    conn.commit()
    _log(request, user, conn, "briefing.link_rotated", f"page {bid}")
    return {**_row(_get(conn, bid)), "token": token}


@router.delete("/{bid}")
def delete(bid: int, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    _get(conn, bid)
    conn.execute("DELETE FROM briefings WHERE id=?", (bid,))
    conn.commit()
    _log(request, user, conn, "briefing.deleted", f"page {bid}")
    return {"ok": True}


# ----------------------------------------------------------- points in time
class PointIn(BaseModel):
    label: str = Field(min_length=1, max_length=60)


@router.get("/points")
def points(user=Depends(require("admin")), conn=Depends(db.get_conn)):
    rows = db.rows(conn, "SELECT id, label, ts, by, data FROM briefing_points ORDER BY ts")
    for p in rows:
        d = json.loads(p.pop("data"))
        p["posture"], p["maturity"] = d["headline"]["posture"], d["headline"]["maturity"]["level"]
        p["used_by"] = [r["id"] for r in conn.execute("SELECT id, config FROM briefings").fetchall() if p["id"] in briefing.clean_config(json.loads(r["config"] or "{}"))["points"]]
    return {"points": rows}


@router.post("/points")
def add_point(body: PointIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    """Freeze today's figures under a name (for example "Before the 2026 audit") so a later page can be compared with them."""
    if conn.execute("SELECT COUNT(*) FROM briefing_points").fetchone()[0] >= MAX_POINTS:
        raise HTTPException(409, f"At most {MAX_POINTS} saved points. Delete an old one first.")
    data = briefing.raw(conn)
    if not data:
        raise HTTPException(409, "Organisation not configured.")
    cur = conn.execute("INSERT INTO briefing_points (label, ts, data, by) VALUES (?,?,?,?)", (body.label.strip(), data["ts"], json.dumps(data), actor(user)))
    conn.commit()
    _log(request, user, conn, "briefing.point_saved", f"point {cur.lastrowid}: {body.label.strip()}", "low")
    return {"id": cur.lastrowid, "label": body.label.strip(), "ts": data["ts"]}


@router.delete("/points/{pid}")
def delete_point(pid: int, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    if not conn.execute("DELETE FROM briefing_points WHERE id=?", (pid,)).rowcount:
        raise HTTPException(404, "That saved point does not exist.")
    for r in conn.execute("SELECT id, config FROM briefings").fetchall():  # no page keeps offering a comparison that no longer exists
        cfg = briefing.clean_config(json.loads(r["config"] or "{}"))
        if pid in cfg["points"]:
            cfg["points"].remove(pid)
            conn.execute("UPDATE briefings SET config=? WHERE id=?", (json.dumps(cfg), r["id"]))
    conn.commit()
    _log(request, user, conn, "briefing.point_deleted", f"point {pid}", "low")
    return {"ok": True}


def _raw_of(conn, ref: str) -> tuple:
    """('live' | point id) -> (label, raw figures)."""
    if ref == "live":
        d = briefing.raw(conn)
        if not d:
            raise HTTPException(409, "Organisation not configured.")
        return "Now", d
    if not ref.isdigit():
        raise HTTPException(404, "Unknown point.")
    r = conn.execute("SELECT label, data FROM briefing_points WHERE id=?", (int(ref),)).fetchone()
    if not r:
        raise HTTPException(404, "That saved point does not exist.")
    return r["label"], json.loads(r["data"])


class PreviewIn(BaseModel):
    config: ConfigIn
    view: str = "live"
    base: Optional[str] = None


def _both(conn, cfg: dict, view: str, base: Optional[str]) -> dict:
    vl, vr = _raw_of(conn, view)
    out = {"data": briefing.shape(vr, cfg), "view_label": vl, "base": None, "base_label": None}
    if base:
        bl, br = _raw_of(conn, base)
        out.update(base=briefing.shape(br, cfg), base_label=bl)
    return out


@router.post("/preview")
def preview(body: PreviewIn, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    """The page exactly as the public would receive it for this draft configuration, so the builder previews the real response."""
    cfg = briefing.clean_config(body.config.model_dump())
    pts = db.rows(conn, "SELECT id, label, ts FROM briefing_points WHERE id IN (%s) ORDER BY ts" % (",".join(str(p) for p in cfg["points"]) or "0"))
    return {**_both(conn, cfg, body.view, body.base), "meta": briefing.meta_of(cfg), "points": pts, "expires": None}


@router.get("/compare")
def compare(a: str = "live", b: str = "", user=Depends(require("admin")), conn=Depends(db.get_conn)):
    """Admin comparison of any two moments with every section at exact detail (the page the public sees is shaped separately)."""
    full = briefing.default_config("auditor")
    full["show_org"] = True
    return {**_both(conn, full, a, b or None), "meta": {**briefing.meta_of(briefing.clean_config({**full, "components": {}, "layout": "report"})), "title": "Comparing two moments", "prepared_for": ""}, "expires": None, "points": db.rows(conn, "SELECT id, label, ts FROM briefing_points ORDER BY ts")}


# ----------------------------------------------------------- the public page
def _open(conn, token: str):
    h = hashlib.sha256(token.encode()).hexdigest()
    for r in conn.execute("SELECT * FROM briefings WHERE enabled=1 AND token_hash!=''").fetchall():
        if hmac.compare_digest(h, r["token_hash"]):
            if r["expires"] and r["expires"] < time.time():
                break
            return r
    raise HTTPException(404, "Not found.")  # one answer for a wrong link, a page switched off and one that has expired


@public.get("/briefing/{token}")
def public_briefing(token: str, response: Response, view: str = "live", base: str = "", conn=Depends(db.get_conn)):
    """No sign-in. The secret link opens one page, shaped to what the administrator chose for that audience and nothing else."""
    r = _open(conn, token)
    cfg = briefing.clean_config(json.loads(r["config"] or "{}"))
    allowed = {str(p) for p in cfg["points"]}
    if (view not in ("live", *allowed)) or (base and (not cfg["compare"] or base not in allowed)):
        raise HTTPException(404, "Not found.")
    out = _both(conn, cfg, view, base or None)
    pts = db.rows(conn, "SELECT id, label, ts FROM briefing_points WHERE id IN (%s) ORDER BY ts" % (",".join(str(p) for p in cfg["points"]) or "0"))
    conn.execute("UPDATE briefings SET views=views+1, last_view=? WHERE id=?", (time.time(), r["id"]))
    conn.commit()
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Robots-Tag"] = "noindex, nofollow"
    return {**out, "meta": briefing.meta_of(cfg), "points": pts if cfg["compare"] else [], "expires": r["expires"], "generated": time.time()}
