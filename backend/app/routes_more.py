"""Assets, notification settings, backup, demo-data controls, incident comments, history search and exports,
and a signed generic event-ingest API for external collectors."""
import csv
import hmac
import io
import json
import re
import sqlite3
import tempfile
import time
from pathlib import Path
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel, Field

from . import audit, crypto, db, engine, lifecycle, mailtpl, ml, notify, siem
from .security import actor, ip_of, require

router = APIRouter(prefix="/api", tags=["more"])


# ------------------------------------------------------------------- assets
class AssetIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    kind: Literal["server", "cloud", "iot", "app", "data"]
    criticality: int = Field(ge=1, le=5)
    data_class: int = Field(default=1, ge=0, le=3)
    owner: str = Field(default="", max_length=60)
    note: str = Field(default="", max_length=300)
    rev: Optional[int] = None


@router.get("/assets")
def assets(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    return {"assets": db.rows(conn, "SELECT * FROM assets WHERE deleted IS NULL ORDER BY criticality DESC, name"), "kinds": engine.ASSET_KINDS,
            "pressure": engine.asset_pressure(conn)}


@router.post("/assets")
def add_asset(body: AssetIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    cur = conn.execute("INSERT INTO assets (name, kind, criticality, data_class, owner, note, created) VALUES (?,?,?,?,?,?,?)",
                       (body.name.strip(), body.kind, body.criticality, body.data_class, body.owner, body.note, time.time()))
    conn.commit()
    lifecycle.record(conn, "asset", cur.lastrowid, actor(user), "created", {"name": body.name.strip(), "kind": body.kind})
    audit.log("framework.asset_added", "low", f"{body.kind} '{body.name[:40]}' criticality {body.criticality}", actor(user), ip_of(request), conn=conn)
    return {"id": cur.lastrowid}


@router.patch("/assets/{asset_id}")
def edit_asset(asset_id: int, body: AssetIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    old = db.one(conn, "SELECT * FROM assets WHERE id=? AND deleted IS NULL", (asset_id,))
    if not old:
        raise HTTPException(404, "Asset not found.")
    lifecycle.check_rev(old, body.rev)
    conn.execute("UPDATE assets SET name=?, kind=?, criticality=?, data_class=?, owner=?, note=?, rev=rev+1 WHERE id=?",
                 (body.name.strip(), body.kind, body.criticality, body.data_class, body.owner, body.note, asset_id))
    conn.commit()
    lifecycle.record(conn, "asset", asset_id, actor(user), "updated", lifecycle.diff(old, {**body.model_dump(), "name": body.name.strip()}, lifecycle.KINDS["asset"]["fields"]))
    audit.log("framework.asset_updated", "low", f"asset {asset_id}", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


@router.delete("/assets/{asset_id}")
def del_asset(asset_id: int, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    if not lifecycle.soft_delete(conn, "asset", asset_id, actor(user)):
        raise HTTPException(404, "Asset not found.")
    audit.log("framework.asset_removed", "low", f"asset {asset_id} moved to the trash", actor(user), ip_of(request), conn=conn)
    return {"ok": True, "trashed": True}


# ------------------------------------------------------------ notifications
class NotifyIn(BaseModel):
    webhook_url: str = Field(default="", max_length=300)
    min_severity: int = Field(default=3, ge=1, le=4)
    smtp_host: str = Field(default="", max_length=120)
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_user: str = Field(default="", max_length=120)
    smtp_password: Optional[str] = Field(default=None, max_length=200)
    smtp_from: str = Field(default="", max_length=120)
    smtp_to: str = Field(default="", max_length=240)
    smtp_tls: bool = True


@router.get("/settings/notify")
def get_notify(user=Depends(require("admin")), conn=Depends(db.get_conn)):
    return notify.public(conn)


@router.put("/settings/notify")
def put_notify(body: NotifyIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    data = body.model_dump(exclude_none=True)
    try:
        notify.save(conn, data)
    except (ValueError, OSError) as exc:
        raise HTTPException(422, str(exc))
    audit.log("admin.notifications_configured", "medium", "notification settings changed", actor(user), ip_of(request), conn=conn)
    return notify.public(conn)


@router.get("/settings/notify/templates")
def mail_templates(user=Depends(require("admin"))):
    return {"templates": [{"id": k, "label": v[0], "about": v[1]} for k, v in mailtpl.CATALOGUE.items()]}


@router.get("/settings/notify/templates/{kind}")
def mail_template(kind: str, user=Depends(require("admin"))):
    if kind not in mailtpl.CATALOGUE:
        raise HTTPException(404, "No such template.")
    subject, text, html = mailtpl.render(kind, mailtpl.sample(kind))
    return {"subject": subject, "text": text, "html": html}


@router.get("/settings/notify/templates/{kind}/render")
def mail_template_render(kind: str, scheme: Literal["light", "dark"] = "light", user=Depends(require("admin"))):
    """The message as a mail client would show it, as its own document for the preview frame. It has its own policy: the application's forbids inline style blocks, which an
    e-mail needs, so the frame would otherwise lose the message's phone and dark-mode rules. Here nothing can run, load or connect; only the message's own styles apply."""
    if kind not in mailtpl.CATALOGUE:
        raise HTTPException(404, "No such template.")
    html = mailtpl.render(kind, mailtpl.sample(kind))[2]
    # a mail client switches to the dark palette when the person's system is dark; in a preview the choice is made by the toggle instead
    html = html.replace("@media (prefers-color-scheme:dark)", "@media all" if scheme == "dark" else "@media not all")
    return HTMLResponse(html, headers={"content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'self'", "x-frame-options": "SAMEORIGIN", "cache-control": "no-store"})


@router.post("/settings/notify/templates/{kind}/send")
def mail_template_send(kind: str, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    """Mail a sample of one template to the configured alert recipients, so you can see it in your own mail client."""
    if kind not in mailtpl.CATALOGUE:
        raise HTTPException(404, "No such template.")
    cfg = notify.load(conn)
    to = [a.strip() for a in cfg["smtp_to"].split(",") if a.strip()]
    if not (cfg["smtp_host"] and to):
        raise HTTPException(409, "Set the mail server and the To address first.")
    subject, text, html = mailtpl.render(kind, mailtpl.sample(kind))
    try:
        notify.send_mail(cfg, to, "[Sample] " + subject, text, html=html)
    except Exception as exc:
        raise HTTPException(502, f"The mail server refused the message: {type(exc).__name__}. Check the settings above.")
    audit.log("admin.mail_sample_sent", "info", f"sample of the {kind} template sent", actor(user), ip_of(request), conn=conn)
    return {"sent_to": len(to)}


@router.post("/settings/notify/test")
def test_notify(request: Request, user=Depends(require("admin"))):
    res = notify.send("Test notification from Aegis", "If you can read this, alert delivery works.", 3, wait=True, meta={"kind": "test"})
    if res is None:
        raise HTTPException(409, "Configure a webhook or e-mail first.")
    return res


# ------------------------------------------------------------------- backup
@router.get("/admin/backup")
def backup(request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    """Consistent snapshot of the database (SQLite online backup API). Key files are NOT included: store them separately."""
    if db.IS_PG:
        raise HTTPException(501, "This install uses PostgreSQL. Back it up with pg_dump (see the README), not from the browser.")
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp) / "aegis-backup.db"
        out = sqlite3.connect(dest)
        conn.backup(out)
        out.close()
        data = dest.read_bytes()
    audit.log("admin.backup_downloaded", "high", f"{len(data)} bytes", actor(user), ip_of(request), conn=conn)
    return Response(data, media_type="application/octet-stream", headers={"Content-Disposition": "attachment; filename=aegis-backup.db"})


# --------------------------------------------------------------------- demo
@router.get("/demo/status")
def demo_status(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    n = lambda sql: conn.execute(sql).fetchone()[0]
    return {"sim": siem.sim_state(), "simulated_events": n("SELECT COUNT(*) FROM events WHERE sim=1"), "simulated_alerts": n("SELECT COUNT(*) FROM alerts WHERE sim=1"),
            "real_events": n("SELECT COUNT(*) FROM events WHERE sim=0"), "dropped": siem.DROPPED["events"], "backend": db.BACKEND}


@router.post("/demo/reset")
def demo_reset(request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    """Remove everything the simulator produced. Real events, the audit trail and your assessment are kept."""
    inc = [r[0] for r in conn.execute("SELECT DISTINCT incident_id FROM alerts WHERE sim=1 AND incident_id IS NOT NULL")]
    for i in inc:
        conn.execute("DELETE FROM incidents WHERE id=?", (i,))
    ev = conn.execute("DELETE FROM events WHERE sim=1").rowcount
    al = conn.execute("DELETE FROM alerts WHERE sim=1").rowcount
    conn.execute("DELETE FROM settings WHERE key LIKE 'remind:%'")
    conn.commit()
    with siem._lock:
        siem.RING.clear()
        siem.ALERT_RING.clear()
        siem.DET.__init__()
    audit.log("admin.demo_data_reset", "medium", f"{ev} events, {al} alerts, {len(inc)} incidents removed", actor(user), ip_of(request), conn=conn)
    return {"events": ev, "alerts": al, "incidents": len(inc)}


# ------------------------------------------------------- incident comments
class CommentIn(BaseModel):
    body: str = Field(min_length=1, max_length=1000)


@router.post("/incidents/{incident_id}/comments")
def add_comment(incident_id: int, body: CommentIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    if not db.one(conn, "SELECT 1 FROM incidents WHERE id=? AND deleted IS NULL", (incident_id,)):
        raise HTTPException(404, "Incident not found.")
    conn.execute("INSERT INTO incident_comments (incident_id, ts, author, body) VALUES (?,?,?,?)", (incident_id, time.time(), user["username"], body.body.strip()))
    conn.commit()
    audit.log("incident.comment", "info", f"incident {incident_id}", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


# ------------------------------------------------------- history and export
def _csv_safe(v):
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s  # neutralise spreadsheet formula injection


def _history_query(hours, source, min_sev, q, before_id, kind):
    sql, args = "SELECT * FROM events WHERE severity >= ? AND ts >= ?", [min_sev, time.time() - hours * 3600]
    if source in siem.SOURCES:
        sql += " AND source = ?"
        args.append(source)
    if kind:
        sql += " AND kind LIKE ?"
        args.append(kind[:40].replace("%", "") + "%")
    if q:
        sql += " AND (msg LIKE ? OR actor LIKE ? OR ip LIKE ?)"
        args += [f"%{q[:60]}%"] * 3
    if before_id:
        sql += " AND id < ?"
        args.append(before_id)
    return sql, args


@router.get("/siem/history")
def history(hours: float = 1, source: str = "", min_sev: int = 0, q: str = "", kind: str = "", before_id: int = 0, limit: int = 100,
            user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    sql, args = _history_query(min(hours, 24 * 30), source, min_sev, q, before_id, kind)
    limit = max(1, min(limit, 300))
    rows = db.rows(conn, sql + " ORDER BY id DESC LIMIT ?", (*args, limit + 1))
    more = len(rows) > limit
    rows = rows[:limit]
    for r in rows:
        r["data"] = json.loads(r["data"])
    return {"rows": rows, "next_before": rows[-1]["id"] if rows and more else None}


@router.get("/siem/export")
def export(kind: Literal["events", "alerts"] = "events", hours: float = 24, user=Depends(require("viewer"))):
    since = time.time() - min(hours, 24 * 30) * 3600
    if kind == "events":
        cols = ["id", "ts", "source", "kind", "severity", "actor", "ip", "msg", "sim"]
        sql = "SELECT id, ts, source, kind, severity, actor, ip, msg, sim FROM events WHERE ts >= ? ORDER BY id LIMIT 50000"
    else:
        cols = ["id", "ts", "rule", "title", "severity", "tactic", "technique", "risk_id", "status", "score", "summary", "entity", "incident_id", "sim"]
        sql = "SELECT id, ts, rule, title, severity, tactic, technique, risk_id, status, score, summary, entity, incident_id, sim FROM alerts WHERE ts >= ? ORDER BY id LIMIT 50000"

    def gen():  # owns its connection: the request-scoped one is closed before streaming begins
        conn = db.connect()
        try:
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(cols)
            yield buf.getvalue()
            for r in conn.execute(sql, (since,)):
                buf.seek(0), buf.truncate()
                w.writerow([_csv_safe(r[c]) for c in cols])
                yield buf.getvalue()
        finally:
            conn.close()

    return StreamingResponse(gen(), media_type="text/csv", headers={"Content-Disposition": f"attachment; filename=aegis-{kind}.csv"})


# ------------------------------------------------------------ link checker
class UrlIn(BaseModel):
    url: str = Field(min_length=3, max_length=2048)


@router.post("/tools/check-url")
def check_url(body: UrlIn, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    """Scores the link text with the PhiUSIIL-trained model. The page is never fetched, so checking a link cannot expose the server."""
    try:
        res = ml.score_url(body.url)
    except RuntimeError as exc:
        raise HTTPException(503, f"Model not available: {exc}")
    audit.log("data.link_checked", "info", f"{res['verdict']} ({res['p_phish']:.2f})", actor(user), ip_of(request), conn=conn)
    return res


# --------------------------------------------- signed generic event ingest
ALLOWED_KINDS = re.compile(r"^(auth\.(fail|success)|http\.(request|sqli|xss|traversal|cmdi)|net\.(flow|scan)|cloud\.(access|download|acl_public|iam_change)|mail\.(inbound|click)|pay\.(txn|decline)|iot\.telemetry)$")


class EventIn(BaseModel):
    source: Literal["web", "iot", "mail", "cloud", "network", "payments", "auth"]
    kind: str = Field(max_length=40)
    severity: int = Field(default=0, ge=0, le=4)
    msg: str = Field(default="", max_length=200)
    actor: Optional[str] = Field(default=None, max_length=60)
    ip: Optional[str] = Field(default=None, max_length=45)
    data: dict = Field(default_factory=dict)


@router.post("/ingest/event")
async def ingest_event(request: Request):
    """Collector API: any system can push events by signing them with a registered device secret (same HMAC scheme as IoT telemetry)."""
    from .routes_ops import verify_signed

    body = await request.body()
    dev, err = verify_signed(request, body)
    if err is not None:
        return err
    try:
        ev = EventIn.model_validate_json(body)
    except Exception:
        return Response(json.dumps({"error": "invalid payload"}), status_code=400, media_type="application/json")
    if not ALLOWED_KINDS.match(ev.kind) or len(json.dumps(ev.data)) > 2000:
        return Response(json.dumps({"error": "event kind not allowed"}), status_code=400, media_type="application/json")
    siem.ingest(ev.source, ev.kind, ev.severity, ev.actor, ev.ip, f"[{dev['name']}] {ev.msg}"[:200], ev.data)
    return Response(json.dumps({"status": "ok"}), status_code=202, media_type="application/json")
