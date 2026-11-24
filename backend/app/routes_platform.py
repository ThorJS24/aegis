"""Platform endpoints: API tokens and docs, webhooks, system health, Prometheus metrics, retention, threat intel, log import, rule quality, playbooks."""
import json
import os
import shutil
import time
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from . import audit, config, db, engine, notify, playbooks, services, siem
from .bus import bus
from .security import actor, ip_of, require

router = APIRouter(prefix="/api", tags=["platform"])
STARTED = time.time()


def _no_token(user):
    if user.get("via_token"):
        raise HTTPException(403, "Manage this from the web interface, not with an API token.")


# ===================================================================== API tokens
class TokenIn(BaseModel):
    name: str = Field(min_length=1, max_length=60)
    role: Literal["viewer", "analyst"] = "viewer"
    days: int = Field(default=90, ge=1, le=365)
    ip_allow: str = Field(default="", max_length=400)  # addresses or networks this key may be used from; empty = anywhere


@router.get("/tokens")
def tokens(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    _no_token(user)
    return db.rows(conn, "SELECT id, name, prefix, role, expires, last_used, created, ip_allow FROM api_tokens WHERE user_id=? ORDER BY id DESC", (user["id"],))


@router.post("/tokens")
def create_token(body: TokenIn, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    _no_token(user)
    if body.role == "analyst" and user["role"] == "viewer":
        raise HTTPException(403, "Your own role does not allow an analyst token.")
    if conn.execute("SELECT COUNT(*) FROM api_tokens WHERE user_id=?", (user["id"],)).fetchone()[0] >= 10:
        raise HTTPException(409, "At most 10 tokens per person. Delete one you no longer use.")
    try:
        allow = services.parse_allow(body.ip_allow)
    except ValueError:
        raise HTTPException(422, "The allowed addresses must be IP addresses or networks such as 203.0.113.7 or 10.0.0.0/24, separated by commas.")
    tid, token = services.make_token(conn, user["id"], body.name.strip(), body.role, body.days, allow)
    audit.log("auth.token_created", "medium", f"{body.name[:30]} ({body.role}, {body.days} days{', limited to ' + allow if allow else ''})", actor(user), ip_of(request), conn=conn)
    return {"id": tid, "token": token, "note": "Copy it now. It is stored only as a hash and cannot be shown again."}


@router.post("/tokens/{tid}/rotate")
def rotate_token(tid: int, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    """A new secret with the same name, scope and address limits and a fresh lifetime; the old secret stops working at once."""
    _no_token(user)
    old = db.one(conn, "SELECT * FROM api_tokens WHERE id=? AND user_id=?", (tid, user["id"]))
    if not old:
        raise HTTPException(404, "No such token.")
    days = max(1, min(365, round((old["expires"] - old["created"]) / 86400)))
    conn.execute("DELETE FROM api_tokens WHERE id=?", (tid,))
    new_id, token = services.make_token(conn, user["id"], old["name"], old["role"], days, old["ip_allow"])
    audit.log("auth.token_rotated", "medium", f"{old['name'][:30]}", actor(user), ip_of(request), conn=conn)
    return {"id": new_id, "token": token, "note": "Copy it now. The old secret no longer works."}


@router.get("/admin/tokens")
def all_tokens(user=Depends(require("admin")), conn=Depends(db.get_conn)):
    """Every API token in the organisation, so a key belonging to someone who left, or one that is never used, can be found and revoked."""
    return db.rows(conn, "SELECT t.id, t.name, t.prefix, t.role, t.expires, t.last_used, t.created, t.ip_allow, u.username AS owner FROM api_tokens t JOIN users u ON u.id=t.user_id ORDER BY t.id DESC")


@router.delete("/admin/tokens/{tid}")
def admin_revoke_token(tid: int, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    row = db.one(conn, "SELECT name, user_id FROM api_tokens WHERE id=?", (tid,))
    if not row:
        raise HTTPException(404, "No such token.")
    conn.execute("DELETE FROM api_tokens WHERE id=?", (tid,))
    conn.commit()
    audit.log("auth.token_revoked", "high", f"token {tid} of user:{row['user_id']} by an administrator", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


@router.delete("/tokens/{tid}")
def delete_token(tid: int, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    _no_token(user)
    if not conn.execute("DELETE FROM api_tokens WHERE id=? AND user_id=?", (tid, user["id"])).rowcount:
        raise HTTPException(404, "No such token.")
    conn.commit()
    audit.log("auth.token_revoked", "medium", f"token {tid}", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


@router.get("/docs/endpoints")
def endpoints(request: Request, user=Depends(require("viewer"))):
    """A readable list of the API, generated from the running application."""
    spec = request.app.openapi()
    out = []
    for path, ops in spec["paths"].items():
        for method, op in ops.items():
            if method in ("get", "post", "put", "patch", "delete"):
                out.append({"method": method.upper(), "path": path, "summary": op.get("summary", ""), "tag": (op.get("tags") or [""])[0],
                            "auth": "none" if path in ("/api/auth/status", "/api/auth/login", "/api/auth/setup", "/api/auth/mfa") or "/sso/" in path or "passkeys/login" in path else "session or token"})
    return {"endpoints": sorted(out, key=lambda e: (e["tag"], e["path"], e["method"])), "howto": "Send 'Authorization: Bearer <token>'. Tokens are read-only (viewer) or can write (analyst); they can never act as an administrator."}


# ===================================================================== webhooks
class HookIn(BaseModel):
    url: str = Field(min_length=8, max_length=400)
    events: list[str] = Field(default_factory=lambda: ["*"], max_length=10)
    enabled: bool = True


def _check_hook(body: HookIn):
    try:
        notify.check_url(body.url)
    except Exception as e:
        raise HTTPException(422, str(e))
    if any(e != "*" and e not in services.EVENTS for e in body.events):
        raise HTTPException(422, "Unknown event. Choose from: " + ", ".join(services.EVENTS))


@router.get("/webhooks")
def list_hooks(user=Depends(require("admin")), conn=Depends(db.get_conn)):
    hooks = db.rows(conn, "SELECT id, url, events, enabled, created FROM webhooks ORDER BY id")
    for h in hooks:
        h["events"] = h["events"].split(",")
        last = db.one(conn, "SELECT ts, ok, detail FROM webhook_log WHERE hook_id=? ORDER BY id DESC LIMIT 1", (h["id"],))
        h["last"] = last
    return {"hooks": hooks, "events": list(services.EVENTS), "log": db.rows(conn, "SELECT * FROM webhook_log ORDER BY id DESC LIMIT 30"),
            "verify": "Each delivery carries X-Aegis-Timestamp and X-Aegis-Signature = sha256 HMAC of '<timestamp>.<body>' with your signing secret. Reject deliveries older than five minutes."}


@router.post("/webhooks")
def add_hook(body: HookIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    _check_hook(body)
    secret = services.new_secret()
    from . import crypto

    cur = conn.execute("INSERT INTO webhooks (url, secret, events, enabled, created, by) VALUES (?,?,?,?,?,?)",
                       (body.url, crypto.seal(secret.encode(), b"webhook"), ",".join(body.events), int(body.enabled), time.time(), actor(user)))
    conn.commit()
    services.invalidate_hooks()
    audit.log("admin.webhook_added", "medium", body.url[:80], actor(user), ip_of(request), conn=conn)
    return {"id": cur.lastrowid, "secret": secret, "note": "Store this signing secret now. It is shown only once."}


@router.delete("/webhooks/{hid}")
def del_hook(hid: int, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    conn.execute("DELETE FROM webhook_log WHERE hook_id=?", (hid,))
    conn.execute("DELETE FROM webhooks WHERE id=?", (hid,))
    conn.commit()
    services.invalidate_hooks()
    audit.log("admin.webhook_removed", "medium", f"webhook {hid}", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


@router.post("/webhooks/{hid}/test")
def test_hook(hid: int, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    h = db.one(conn, "SELECT * FROM webhooks WHERE id=?", (hid,))
    if not h:
        raise HTTPException(404, "No such webhook.")
    ok, detail = services._deliver(h, "test", {"message": "Hello from Aegis"})
    conn.execute("INSERT INTO webhook_log (hook_id, ts, event, ok, detail) VALUES (?,?,?,?,?)", (hid, time.time(), "test", int(ok), detail))
    conn.commit()
    return {"ok": ok, "detail": detail}


# ===================================================================== health and metrics
def _dir_size(p) -> int:
    try:
        return sum(f.stat().st_size for f in p.rglob("*") if f.is_file())
    except OSError:
        return 0


@router.get("/admin/health")
def health(request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    now = time.time()
    n = lambda sql, a=(): conn.execute(sql, a).fetchone()[0]
    if db.IS_PG:
        dbsize = n("SELECT pg_database_size(current_database())")
    else:
        dbsize = config.DB_PATH.stat().st_size if config.DB_PATH.exists() else 0
    disk = shutil.disk_usage(config.DATA_DIR)
    chain = audit.verify_chain(conn)
    return {
        "database": {"backend": db.BACKEND, "size_bytes": dbsize, "events": n("SELECT COUNT(*) FROM events"), "alerts": n("SELECT COUNT(*) FROM alerts"), "audit_entries": chain["count"]},
        "queue": {"pending_local": siem._q.qsize(), "pending_shared": bus.pending_events(), "dropped": siem.DROPPED["events"], "events_last_minute": n("SELECT COUNT(*) FROM events WHERE ts > ?", (now - 60,))},
        "workers": {"id": bus.worker, "leader": bus.is_leader(), "redis": "up" if bus.ping() else "down" if bus.enabled else "not used", "shared_state": bus.enabled},
        "storage": {"data_dir_free_gb": round(disk.free / 1e9, 1), "disk_used_pct": round(disk.used / disk.total * 100), "uploads_bytes": _dir_size(config.UPLOAD_DIR)},
        "integrity": {"audit_chain_ok": chain["ok"], "last_full_check": chain.get("last_full_at")},
        "process": {"uptime_s": int(now - STARTED), "python": __import__("sys").version.split()[0], "simulator": siem.sim_state()},
        "reports": {"schedules": n("SELECT COUNT(*) FROM report_schedules WHERE enabled=1"), "failed_recently": n("SELECT COUNT(*) FROM report_log WHERE status='failed' AND ts > ?", (now - 7 * 86400,))},
    }


@router.get("/prom", response_class=PlainTextResponse)
def prometheus(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    """Prometheus text format. Scrape it with a viewer API token: Authorization: Bearer aeg_..."""
    now = time.time()
    n = lambda sql, a=(): conn.execute(sql, a).fetchone()[0]
    o = engine.overview(conn)
    lines = []

    def g(name, help_, value, kind="gauge"):
        lines.extend([f"# HELP {name} {help_}", f"# TYPE {name} {kind}", f"{name} {value}"])
    g("aegis_posture_score", "Weighted control coverage, 0-100", o.get("posture", 0))
    g("aegis_risk_remaining_percent", "Residual risk index", o.get("residual_index", 0))
    for band, c in (o.get("risk_counts") or {}).items():
        lines.append(f'aegis_risks{{band="{band}"}} {c}')
    g("aegis_open_alerts", "Alerts that are new or acknowledged", n("SELECT COUNT(*) FROM alerts WHERE status IN ('new','ack')"))
    g("aegis_open_incidents", "Incidents not yet closed", n("SELECT COUNT(*) FROM incidents WHERE deleted IS NULL AND status != 'closed'"))
    g("aegis_overdue_tasks", "Open tasks past their due date", n("SELECT COUNT(*) FROM tasks WHERE deleted IS NULL AND status != 'done' AND due < ?", (now,)))
    g("aegis_events_total", "Events stored", n("SELECT COUNT(*) FROM events"), "counter")
    g("aegis_events_dropped_total", "Events shed because the write queue was full", siem.DROPPED["events"], "counter")
    g("aegis_event_queue_depth", "Events waiting to be written", siem._q.qsize() + bus.pending_events())
    g("aegis_is_leader", "1 if this worker runs detection", int(bus.is_leader()))
    g("aegis_uptime_seconds", "Seconds since this worker started", int(now - STARTED), "counter")
    return "\n".join(lines) + "\n"


# ===================================================================== retention
class RetentionIn(BaseModel):
    events_days: int = Field(ge=1, le=3650)
    alerts_days: int = Field(ge=7, le=3650)
    logs_days: int = Field(ge=7, le=3650)


DEFAULT_RETENTION = {"events_days": 30, "alerts_days": 180, "logs_days": 90}


def get_retention(conn) -> dict:
    r = conn.execute("SELECT value FROM settings WHERE key='retention'").fetchone()
    return {**DEFAULT_RETENTION, **(json.loads(r["value"]) if r else {})}


@router.get("/admin/retention")
def retention(user=Depends(require("admin")), conn=Depends(db.get_conn)):
    return {**get_retention(conn), "note": "The audit trail is never purged: deleting entries would break its hash chain. Registers and incidents are kept until a person deletes them."}


@router.put("/admin/retention")
def set_retention(body: RetentionIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('retention', ?)", (json.dumps(body.model_dump()),))
    conn.commit()
    audit.log("admin.retention_changed", "high", json.dumps(body.model_dump()), actor(user), ip_of(request), conn=conn)
    return body.model_dump()


def purge(conn) -> dict:
    """Apply the retention settings. Alerts tied to a still-open incident are always kept."""
    r, now = get_retention(conn), time.time()
    ev = conn.execute("DELETE FROM events WHERE ts < ?", (now - r["events_days"] * 86400,)).rowcount
    al = conn.execute("DELETE FROM alerts WHERE ts < ? AND (incident_id IS NULL OR incident_id IN (SELECT id FROM incidents WHERE status = 'closed'))", (now - r["alerts_days"] * 86400,)).rowcount
    lg = conn.execute("DELETE FROM report_log WHERE ts < ?", (now - r["logs_days"] * 86400,)).rowcount
    lg += conn.execute("DELETE FROM webhook_log WHERE ts < ?", (now - r["logs_days"] * 86400,)).rowcount
    lg += conn.execute("DELETE FROM playbook_runs WHERE ts < ?", (now - r["logs_days"] * 86400,)).rowcount
    conn.commit()
    return {"events": ev, "alerts": al, "logs": lg}


# ===================================================================== threat intel
@router.get("/intel")
def intel(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    counts = {r["source"]: r["n"] for r in conn.execute("SELECT source, COUNT(*) n FROM intel_ips GROUP BY source")}
    last = conn.execute("SELECT MAX(added) FROM intel_ips").fetchone()[0]
    return {"feeds": [{"id": k, "label": services.LABEL[k], "url": v, "count": counts.get(k, 0)} for k, v in services.FEEDS.items()], "updated": last}


@router.post("/intel/refresh")
def intel_refresh(request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    res = services.refresh_intel(conn)
    audit.log("siem.intel_refreshed", "low", json.dumps(res)[:200], actor(user), ip_of(request), conn=conn)
    return res


@router.get("/intel/lookup")
def intel_lookup(ip: str, user=Depends(require("viewer"))):
    if not services.IPV4.match(ip):
        raise HTTPException(422, "Enter an IPv4 address.")
    return {"ip": ip, "match": services.intel_lookup(ip)}


# ===================================================================== log import
class ImportIn(BaseModel):
    format: Literal["ssh", "nginx", "windows"]
    text: str = Field(min_length=1, max_length=262144)


@router.get("/siem/import/formats")
def import_formats(user=Depends(require("viewer"))):
    return {k: v[0] for k, v in services.FORMATS.items()}


@router.post("/siem/import")
def import_logs(body: ImportIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    parsed = services.parse(body.format, body.text)
    for ev in parsed["events"]:
        siem.ingest(ev["source"], ev["kind"], ev["severity"], ev.get("actor"), ev.get("ip"), ev["msg"], {**ev.get("data", {}), "imported": True})
    audit.log("siem.logs_imported", "low", f"{body.format}: {len(parsed['events'])} events, {parsed['skipped']} lines skipped", actor(user), ip_of(request), conn=conn)
    return {"imported": len(parsed["events"]), "skipped": parsed["skipped"], "sample": parsed["events"][:3],
            "note": "Events are recorded at import time (the original timestamps are not used), so detection windows apply to the import as a burst."}


# ===================================================================== rule quality
@router.get("/siem/rule-quality")
def rule_quality(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    since = time.time() - 30 * 86400
    rows = db.rows(conn, "SELECT rule, COUNT(*) total, SUM(CASE WHEN status='false_positive' THEN 1 ELSE 0 END) fp, SUM(CASE WHEN status IN ('resolved','incident') THEN 1 ELSE 0 END) real_, "
                         "SUM(CASE WHEN status IN ('new','ack') THEN 1 ELSE 0 END) open_, SUM(CASE WHEN sim=1 THEN 1 ELSE 0 END) simulated FROM alerts WHERE ts > ? GROUP BY rule ORDER BY total DESC", (since,))
    out = []
    for r in rows:
        decided = r["fp"] + r["real_"]
        fp_rate = round(r["fp"] / decided * 100) if decided else None
        advice = ("Mostly false alarms: raise the threshold or lengthen the window." if fp_rate is not None and fp_rate >= 50 and decided >= 5
                  else "Very noisy and rarely triaged: review whether this needs an analyst or an automatic playbook." if r["total"] >= 50 and decided < r["total"] * 0.1
                  else "Needs triage: " + str(r["open_"]) + " alerts are still open." if r["open_"] >= 10 else "")
        out.append({"rule": r["rule"], "title": (siem.RULES.get(r["rule"]) or {}).get("title", r["rule"]), "total": r["total"], "false_positives": r["fp"], "confirmed": r["real_"],
                    "open": r["open_"], "simulated": r["simulated"], "fp_rate": fp_rate, "noise": min(100, round((fp_rate or 0) * 0.6 + min(r["total"], 100) * 0.4)), "advice": advice})
    return {"rules": out, "window_days": 30, "note": "A false-positive rate is only meaningful once analysts have marked alerts. Simulated alerts are included and counted separately."}


# ===================================================================== playbooks
class PlaybookIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    rule: str = Field(default="*", max_length=60)
    min_severity: int = Field(default=3, ge=1, le=4)
    actions: list[dict] = Field(min_length=1, max_length=6)
    enabled: bool = True
    include_simulated: bool = False


def _pb(body: PlaybookIn) -> str:
    if body.rule != "*" and body.rule not in siem.RULES and not body.rule.startswith("custom:"):
        raise HTTPException(422, "Unknown detection rule.")
    try:
        return json.dumps(playbooks.validate(body.actions))
    except (ValueError, TypeError) as e:
        raise HTTPException(422, str(e))


@router.get("/playbooks")
def list_playbooks(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    rows = db.rows(conn, "SELECT * FROM playbooks ORDER BY id")
    for r in rows:
        r["actions"] = json.loads(r["actions"])
    return {"playbooks": rows, "rules": [{"id": k, "title": v["title"]} for k, v in siem.RULES.items()], "actions": list(playbooks.ACTIONS),
            "runs": db.rows(conn, "SELECT r.*, p.name FROM playbook_runs r JOIN playbooks p ON p.id = r.playbook_id ORDER BY r.id DESC LIMIT 30")}


@router.post("/playbooks")
def add_playbook(body: PlaybookIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    acts = _pb(body)
    cur = conn.execute("INSERT INTO playbooks (name, rule, min_severity, actions, enabled, include_simulated, created, by) VALUES (?,?,?,?,?,?,?,?)",
                       (body.name.strip(), body.rule, body.min_severity, acts, int(body.enabled), int(body.include_simulated), time.time(), actor(user)))
    conn.commit()
    playbooks.invalidate()
    audit.log("admin.playbook_created", "high", f"{body.name[:40]} on {body.rule}", actor(user), ip_of(request), conn=conn)
    return {"id": cur.lastrowid}


@router.put("/playbooks/{pid}")
def put_playbook(pid: int, body: PlaybookIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    acts = _pb(body)
    if not conn.execute("UPDATE playbooks SET name=?, rule=?, min_severity=?, actions=?, enabled=?, include_simulated=? WHERE id=?",
                        (body.name.strip(), body.rule, body.min_severity, acts, int(body.enabled), int(body.include_simulated), pid)).rowcount:
        raise HTTPException(404, "No such playbook.")
    conn.commit()
    playbooks.invalidate()
    audit.log("admin.playbook_changed", "high", f"playbook {pid}", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


@router.delete("/playbooks/{pid}")
def del_playbook(pid: int, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    conn.execute("DELETE FROM playbook_runs WHERE playbook_id=?", (pid,))
    conn.execute("DELETE FROM playbooks WHERE id=?", (pid,))
    conn.commit()
    playbooks.invalidate()
    audit.log("admin.playbook_removed", "high", f"playbook {pid}", actor(user), ip_of(request), conn=conn)
    return {"ok": True}
