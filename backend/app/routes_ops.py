import asyncio
import hmac
import json
import platform
import re
import secrets
import sqlite3
import sys
import time
from typing import Literal, Optional

import cryptography
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from .bus import bus
from . import audit, config, crypto, db, engine, kb, legal, legal_review, lifecycle, ml, navigator, report, security, shield, siem
from .security import actor, ip_of, require

router = APIRouter(prefix="/api", tags=["operations"])


# ----------------------------------------------------------------------- SIEM
def _since_db(last_e, last_a):
    c = db.connect()
    try:
        return siem.since_db(c, last_e, last_a)
    finally:
        c.close()


@router.get("/siem/stream")
async def stream(request: Request, user=Depends(require("viewer"))):
    async def gen():
        c0 = db.connect()
        try:
            last_e, last_a = siem.cursor(c0)
        finally:
            c0.close()
        yield "retry: 3000\n\n"
        beat = 0
        shield.STREAMS = getattr(shield, "STREAMS", 0) + 1  # a gauge for the Tech stack page
        while True:
            if await request.is_disconnected():
                shield.STREAMS = max(0, getattr(shield, "STREAMS", 1) - 1)
                break
            if bus.enabled:
                evs, als = await asyncio.get_running_loop().run_in_executor(None, _since_db, last_e, last_a)
            else:
                evs, als = siem.since(last_e, last_a)
            for e in evs:
                last_e = e["id"]
                yield f"event: event\ndata: {json.dumps(e)}\n\n"
            for a in als:
                last_a = a["id"]
                yield f"event: alert\ndata: {json.dumps(a)}\n\n"
            beat += 1
            if beat % 25 == 0:
                yield ": keep-alive\n\n"
            await asyncio.sleep(0.6)

    return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@router.get("/siem/events")
def events(response: Response, limit: int = 100, offset: int = 0, source: str = "", min_sev: int = 0, q: str = "", user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    sql, args = "FROM events WHERE severity >= ?", [min_sev]
    if source in siem.SOURCES:
        sql += " AND source = ?"
        args.append(source)
    if q:
        sql += " AND (msg LIKE ? OR actor LIKE ? OR ip LIKE ? OR kind LIKE ?)"
        args += [f"%{q[:60]}%"] * 4
    response.headers["X-Total-Count"] = str(conn.execute("SELECT COUNT(*) " + sql, args).fetchone()[0])
    rows = db.rows(conn, "SELECT * " + sql + " ORDER BY id DESC LIMIT ? OFFSET ?", (*args, max(1, min(limit, 300)), max(0, offset)))
    for r in rows:
        r["data"] = json.loads(r["data"])
    return rows


@router.get("/siem/alerts")
def alerts(response: Response, status: str = "", limit: int = 100, offset: int = 0, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    sql, args = "FROM alerts", []
    if status in ("new", "ack", "incident", "closed", "false_positive"):
        sql += " WHERE status = ?"
        args.append(status)
    response.headers["X-Total-Count"] = str(conn.execute("SELECT COUNT(*) " + sql, args).fetchone()[0])
    rows = db.rows(conn, "SELECT * " + sql + " ORDER BY id DESC LIMIT ? OFFSET ?", (*args, max(1, min(limit, 300)), max(0, offset)))
    for r in rows:
        r["event_ids"] = json.loads(r["event_ids"])
        r["action"] = siem.RULES.get(r["rule"], {}).get("action", "")
    return rows


@router.get("/siem/alerts/{alert_id}")
def alert_detail(alert_id: int, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    a = db.one(conn, "SELECT * FROM alerts WHERE id=?", (alert_id,))
    if not a:
        raise HTTPException(404, "Alert not found.")
    ids = json.loads(a["event_ids"])
    a["event_ids"] = ids
    a["events"] = []
    if ids:
        marks = ",".join("?" * len(ids))
        a["events"] = db.rows(conn, f"SELECT * FROM events WHERE id IN ({marks}) ORDER BY ts", ids)
        for e in a["events"]:
            e["data"] = json.loads(e["data"])
    rule = siem.RULES.get(a["rule"], {})
    a["action"] = rule.get("action", "")
    a["reportable"] = bool(rule.get("certin"))
    risk = kb.RISK_INDEX.get(a["risk_id"] or "")
    a["risk"] = {"id": risk["id"], "title": risk["title"], "controls": risk["controls"]} if risk else None
    return a


class AlertAction(BaseModel):
    action: Literal["ack", "false_positive", "escalate", "reopen", "close"]


@router.patch("/siem/alerts/{alert_id}")
def alert_action(alert_id: int, body: AlertAction, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    a = db.one(conn, "SELECT * FROM alerts WHERE id=?", (alert_id,))
    if not a:
        raise HTTPException(404, "Alert not found.")
    incident_id = a["incident_id"]
    if body.action == "escalate":
        incident_id = siem.escalate(conn, alert_id)
    else:
        new = {"ack": "ack", "false_positive": "false_positive", "reopen": "new", "close": "closed"}[body.action]
        conn.execute("UPDATE alerts SET status=? WHERE id=?", (new, alert_id))
        conn.commit()
    audit.log("siem.alert_" + body.action, "low", f"alert {alert_id}", actor(user), ip_of(request), conn=conn)
    return {"ok": True, "incident_id": incident_id}


@router.get("/siem/stats")
def siem_stats(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    return siem.stats(conn)


class SimIn(BaseModel):
    scenario: str = Field(max_length=40)
    targets: list[str] = Field(default_factory=list, max_length=40)  # ids of nodes on the network map; empty means the generic scenario


def _alert_counts(conn, since: float) -> dict:
    out: dict = {}
    for r in db.rows(conn, "SELECT data FROM events WHERE sim=1 AND ts > ? AND data LIKE '%\"node\"%'", (since,)):
        try:
            nid = json.loads(r["data"] or "{}").get("node")
        except ValueError:
            continue
        if nid:
            out[nid] = out.get(nid, 0) + 1
    return out


@router.get("/siem/targets")
def sim_targets(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    """Every node on the network map as an attack target, with the scenarios that make sense against it and how many simulated events it took recently."""
    if not db.one(conn, "SELECT 1 FROM network_nodes"):  # the map is created on first view; attacking before anyone has opened it should not find it empty
        from . import network
        from .routes_grc import _store_net
        _store_net(conn, *network.template("flat"), sample=True)
    nodes = db.rows(conn, "SELECT * FROM network_nodes ORDER BY label")
    hits = _alert_counts(conn, time.time() - 1800)
    scn = siem.SCENARIOS
    return {"targets": [{**siem.make_target(n), "scenarios": [k for k in scn if siem.applicable(k, n["kind"])], "recent_events": hits.get(n["id"], 0)}
                        for n in nodes if n["kind"] != "internet"],
            "scenarios": {k: {"label": v[0], "kinds": sorted(siem.APPLIES.get(k, siem.ALL_KINDS))} for k, v in scn.items()}}


@router.post("/siem/simulate")
def simulate(body: SimIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    if body.scenario not in siem.SCENARIOS:
        raise HTTPException(404, "Unknown scenario.")
    if not body.targets:
        siem.simulate(body.scenario)
        audit.log("siem.simulation_started", "low", body.scenario, actor(user), ip_of(request))
        return {"ok": True, "started": 1}
    started = []
    for nid in dict.fromkeys(body.targets):
        n = db.one(conn, "SELECT * FROM network_nodes WHERE id=?", (nid,))
        if not n:
            raise HTTPException(404, f"No node '{nid}' on the network map.")
        if n["kind"] == "internet" or not siem.applicable(body.scenario, n["kind"]):
            raise HTTPException(422, f"{siem.SCENARIOS[body.scenario][0]} does not apply to {n['label']} ({n['kind']}). Pick a scenario listed for that node.")
        started.append(siem.make_target(n))
    for t in started:
        siem.simulate(body.scenario, t)
    audit.log("siem.simulation_started", "low", f"{body.scenario} against {', '.join(t['label'] for t in started)}", actor(user), ip_of(request))
    return {"ok": True, "started": len(started)}


class SimToggle(BaseModel):
    paused: bool


@router.post("/siem/sim")
def sim_toggle(body: SimToggle, user=Depends(require("analyst"))):
    return siem.set_sim_paused(body.paused)


# ------------------------------------------------------------------ incidents
def _inc(row):
    row["alert_ids"] = json.loads(row["alert_ids"])
    row["checklist"] = json.loads(row["checklist"])
    return row


@router.get("/incidents")
def incidents(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    out = []
    for r in db.rows(conn, "SELECT * FROM incidents WHERE deleted IS NULL ORDER BY id DESC LIMIT 100"):
        r = _inc(r)
        r["progress"] = round(100 * sum(1 for c in r["checklist"] if c["done"]) / max(1, len(r["checklist"])))
        r.pop("checklist")
        out.append(r)
    return out


@router.get("/incidents/{incident_id}")
def incident(incident_id: int, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    r = db.one(conn, "SELECT * FROM incidents WHERE id=? AND deleted IS NULL", (incident_id,))
    if not r:
        raise HTTPException(404, "Incident not found.")
    r = _inc(r)
    r["comments"] = db.rows(conn, "SELECT id, ts, author, body FROM incident_comments WHERE incident_id=? ORDER BY id", (incident_id,))
    r["attachments"] = db.rows(conn, "SELECT id, name, size, sha256, scanned, note, added, by FROM incident_files WHERE incident_id=? ORDER BY id", (incident_id,))
    r["alerts"] = db.rows(conn, f"SELECT id, ts, title, severity, tactic, technique, summary, risk_id FROM alerts WHERE incident_id=? ORDER BY ts", (incident_id,))
    ids = []
    for a in db.rows(conn, "SELECT event_ids FROM alerts WHERE incident_id=?", (incident_id,)):
        ids += json.loads(a["event_ids"])
    r["timeline"] = []
    if ids:
        marks = ",".join("?" * len(ids))
        r["timeline"] = db.rows(conn, f"SELECT id, ts, source, kind, severity, actor, ip, msg FROM events WHERE id IN ({marks}) ORDER BY ts", ids)
    r["blocked"] = db.rows(conn, "SELECT id, name, size, sha256, signature, ts, by FROM blocked_uploads WHERE incident_id=? ORDER BY id", (incident_id,))
    case = db.one(conn, "SELECT id, title FROM cases WHERE incident_id=? AND deleted IS NULL ORDER BY id LIMIT 1", (incident_id,))
    r["case"] = case
    if case:  # what the analyst did in the case lab, and uploads ClamAV refused, belong on the same timeline
        r["timeline"] += [{"id": -a["id"], "ts": a["ts"], "source": "case", "kind": f"case.{a['kind']}", "severity": 0, "actor": a["by"], "ip": None, "msg": a["text"]}
                          for a in db.rows(conn, "SELECT id, ts, kind, text, by FROM case_actions WHERE case_id=? AND kind IN ('command','objective','siem') ORDER BY id", (case["id"],))]
    r["timeline"] += [{"id": -1_000_000 - b["id"], "ts": b["ts"], "source": "case", "kind": "case.upload", "severity": 3, "actor": b["by"], "ip": None, "msg": f"Upload blocked by ClamAV: {b['name']} ({b['signature']})"} for b in r["blocked"]]
    r["timeline"].sort(key=lambda t: t["ts"])
    return r


@router.get("/incidents/{incident_id}/navigator")
def incident_navigator(incident_id: int, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    """The incident's attack path as an ATT&CK Navigator layer file (download). Built from the alerts already attached to it."""
    r = db.one(conn, "SELECT id, title, ts_open FROM incidents WHERE id=? AND deleted IS NULL", (incident_id,))
    if not r:
        raise HTTPException(404, "Incident not found.")
    alerts = db.rows(conn, "SELECT ts, title, severity, tactic, technique, sim FROM alerts WHERE incident_id=? ORDER BY ts", (incident_id,))
    org = engine.get_org(conn)
    body = navigator.layer(r, alerts, (org or {}).get("name", ""))
    return JSONResponse(body, headers={"content-disposition": f'attachment; filename="aegis-incident-{incident_id}-attack-layer.json"'})


class IncidentPatch(BaseModel):
    status: Optional[Literal["open", "contained", "closed"]] = None
    toggle: Optional[str] = Field(default=None, max_length=40)
    notes: Optional[str] = Field(default=None, max_length=2000)
    assignee: Optional[str] = Field(default=None, max_length=40)
    personal_data: Optional[bool] = None
    certin_reportable: Optional[bool] = None
    certin_reported: Optional[bool] = None
    dpdp_reported: Optional[bool] = None
    rev: Optional[int] = None


@router.patch("/incidents/{incident_id}")
def patch_incident(incident_id: int, body: IncidentPatch, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    r = db.one(conn, "SELECT * FROM incidents WHERE id=? AND deleted IS NULL", (incident_id,))
    if not r:
        raise HTTPException(404, "Incident not found.")
    lifecycle.check_rev(r, body.rev)
    checklist = json.loads(r["checklist"])
    now = time.time()
    upd = {}
    if body.toggle:
        for item in checklist:
            if item["id"] == body.toggle:
                item["done"] = not item["done"]
                item["done_at"] = now if item["done"] else None
    if body.personal_data is not None:
        upd["personal_data"] = int(body.personal_data)
        if body.personal_data:
            if not any(c["proc"] == "PRO-BREACH" for c in checklist):
                checklist += siem._checklist(True)[len(kb.PROC_INDEX["PRO-IR"]["steps"]):]
            if not r["dpdp_deadline"]:
                upd["dpdp_deadline"] = r["ts_open"] + config.DPDP_REPORT_HOURS * 3600
    if body.certin_reportable is not None:
        upd["certin_deadline"] = r["ts_open"] + config.CERTIN_HOURS * 3600 if body.certin_reportable else None
    if body.certin_reported is not None:
        upd["certin_reported"] = now if body.certin_reported else None
    if body.dpdp_reported is not None:
        upd["dpdp_reported"] = now if body.dpdp_reported else None
    if body.notes is not None:
        upd["notes"] = body.notes
    if body.assignee is not None:
        upd["assignee"] = body.assignee.strip()
    if body.status:
        upd["status"] = body.status
        upd["ts_close"] = now if body.status == "closed" else None
        if body.status == "closed":
            conn.execute("UPDATE alerts SET status='closed' WHERE incident_id=?", (incident_id,))
    upd["checklist"] = json.dumps(checklist)
    sets = ", ".join(f"{k}=?" for k in upd) + ", rev=rev+1"
    conn.execute(f"UPDATE incidents SET {sets} WHERE id=?", (*upd.values(), incident_id))
    conn.commit()
    changes = lifecycle.diff(r, {k: v for k, v in upd.items() if k != "checklist"}, ("status", "assignee", "personal_data", "certin_deadline", "dpdp_deadline", "certin_reported", "dpdp_reported"))
    if "notes" in upd and upd["notes"] != r["notes"]:
        changes["notes"] = "edited"
    if body.toggle:
        changes["checklist"] = f"toggled {body.toggle}"
    if changes:
        lifecycle.record(conn, "incident", incident_id, actor(user), "updated", changes)
    audit.log("incident.updated", "low", f"incident {incident_id}: {sorted(body.model_dump(exclude_none=True))}", actor(user), ip_of(request), conn=conn)
    return incident(incident_id, user, conn)


# ------------------------------------------------------------- IoT / sources
class DeviceIn(BaseModel):
    name: str = Field(min_length=1, max_length=40)
    kind: Literal["camera", "sensor", "access", "meter", "other"] = "sensor"


@router.get("/devices")
def devices(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    return db.rows(conn, "SELECT id, name, kind, created, last_seen, readings FROM devices ORDER BY created DESC")


@router.post("/devices")
def add_device(body: DeviceIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    dev_id, secret = "dev_" + secrets.token_hex(6), secrets.token_hex(32)
    conn.execute("INSERT INTO devices (id,name,kind,secret_sealed,created) VALUES (?,?,?,?,?)",
                 (dev_id, body.name.strip(), body.kind, crypto.seal(secret.encode(), dev_id.encode()), time.time()))
    conn.commit()
    audit.log("iot.device_registered", "info", dev_id, actor(user), ip_of(request), conn=conn)
    return {"id": dev_id, "secret": secret}  # shown exactly once; stored sealed (AES-256-GCM)


@router.delete("/devices/{device_id}")
def del_device(device_id: str, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    conn.execute("DELETE FROM devices WHERE id=?", (device_id,))
    conn.commit()
    audit.log("iot.device_removed", "medium", device_id, actor(user), ip_of(request), conn=conn)
    return {"ok": True}


def _reject(request, device_id, why, status=401):
    siem.ingest("iot", "iot.auth_fail", 2, device_id[:24] or "?", ip_of(request), f"device rejected: {why}")
    return Response(json.dumps({"error": "rejected"}), status_code=status, media_type="application/json")


def verify_signed(request: Request, body: bytes):
    """HMAC-SHA256 over timestamp.nonce.body with the device's sealed secret; timestamp window and one-time nonce.
    Returns (device_row, None) or (None, error_response)."""
    device_id = request.headers.get("x-device-id", "")
    nonce, signature = request.headers.get("x-nonce", ""), request.headers.get("x-signature", "")
    try:
        ts = float(request.headers.get("x-timestamp", ""))
    except ValueError:
        return None, _reject(request, device_id, "bad timestamp")
    conn = db.connect()
    try:
        dev = db.one(conn, "SELECT * FROM devices WHERE id=?", (device_id,))
        if dev is None or not re.fullmatch(r"[A-Za-z0-9]{8,64}", nonce):
            return None, _reject(request, device_id, "unknown device or bad nonce")
        expected = crypto.hmac_hex(crypto.unseal(dev["secret_sealed"], device_id.encode()), f"{ts}.{nonce}.".encode() + body)
        if not hmac.compare_digest(expected, signature):
            return None, _reject(request, device_id, "bad signature")
        if abs(time.time() - ts) > 60:
            return None, _reject(request, device_id, "stale timestamp")
        conn.execute("DELETE FROM nonces WHERE ts < ?", (time.time() - 120,))
        conn.commit()
        try:  # stored only after the signature verified, so attackers cannot fill the table
            conn.execute("INSERT INTO nonces VALUES (?,?)", (device_id + nonce, time.time()))
            conn.commit()
        except db.IntegrityError:
            conn.rollback()
            return None, _reject(request, device_id, "replayed nonce", 409)
        conn.execute("UPDATE devices SET last_seen=? WHERE id=?", (time.time(), device_id))
        conn.commit()
        return dev, None
    finally:
        conn.close()


@router.post("/ingest/iot")
async def ingest_iot(request: Request):
    """Machine API. No cookies: every message is authenticated by HMAC-SHA256 over timestamp.nonce.body."""
    body = await request.body()
    dev, err = verify_signed(request, body)
    if err is not None:
        return err
    try:
        temp = float(json.loads(body)["temperature"])
        if not -50.0 <= temp <= 150.0:
            raise ValueError
    except (ValueError, KeyError, TypeError):
        siem.ingest("iot", "iot.telemetry", 2, dev["name"], ip_of(request), f"{dev['name']}: implausible reading", {"out_of_range": True})
        return Response(json.dumps({"error": "invalid payload"}), status_code=400, media_type="application/json")
    conn = db.connect()
    try:
        conn.execute("UPDATE devices SET readings=readings+1 WHERE id=?", (dev["id"],))
        conn.commit()
    finally:
        conn.close()
    siem.ingest("iot", "iot.telemetry", 0, dev["name"], ip_of(request), f"{dev['name']} reading {temp}", {"temperature": temp})
    return Response(json.dumps({"status": "ok"}), status_code=201, media_type="application/json")


# --------------------------------------------------------------------- audit
@router.get("/audit")
def audit_list(severity: str = "", category: str = "", limit: int = 150, offset: int = 0, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    sql, args = "FROM audit WHERE 1=1", []
    if severity in audit.SEVERITIES:
        sql += " AND severity=?"
        args.append(severity)
    if category in audit.CATEGORIES.values():
        sql += " AND category=?"
        args.append(category)
    total = conn.execute("SELECT COUNT(*) " + sql, args).fetchone()[0]
    rows = db.rows(conn, "SELECT * " + sql + " ORDER BY id DESC LIMIT ? OFFSET ?", (*args, max(1, min(limit, 500)), max(0, offset)))
    if user["role"] == "admin":
        names = {f"user:{u['id']}": u["username"] for u in db.rows(conn, "SELECT id, username FROM users")}
        for r in rows:
            r["actor_name"] = names.get(r["actor"], "")
    return {"rows": rows, "total": total, "offset": max(0, offset), "categories": sorted(audit.CATEGORIES.values()), "severities": list(audit.SEVERITIES)}


@router.get("/audit/verify")
def audit_verify(full: bool = False, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    return audit.verify_chain(conn, full=full)


@router.get("/audit/export")
def audit_export(request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    chain = audit.verify_chain(conn, full=True)
    entries = db.rows(conn, "SELECT * FROM audit ORDER BY id")
    payload = json.dumps({"chain_ok": chain["ok"], "head": chain.get("head"), "entries": entries}, sort_keys=True, separators=(",", ":"))
    package = {"payload": payload, "signature": crypto.sign(payload.encode()), "public_key": crypto.public_key_pem(), "algorithm": "Ed25519"}
    audit.log("forensics.audit_exported", "medium", f"{len(entries)} entries", actor(user), ip_of(request), conn=conn)
    return Response(json.dumps(package, indent=2), media_type="application/json", headers={"Content-Disposition": "attachment; filename=aegis-audit-evidence.json"})


# --------------------------------------------------------------------- users
class UserIn(BaseModel):
    username: str = Field(max_length=32)
    password: str = Field(max_length=128)
    role: Literal["viewer", "analyst", "admin"] = "viewer"


class UserPatch(BaseModel):
    role: Optional[Literal["viewer", "analyst", "admin"]] = None
    unlock: bool = False


@router.get("/users")
def users(user=Depends(require("admin")), conn=Depends(db.get_conn)):
    return db.rows(conn, "SELECT id, username, role, mfa_enabled, must_change, locked_until, disabled, disabled_until, expires, created FROM users WHERE deleted IS NULL ORDER BY id")


@router.post("/users")
def add_user(body: UserIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    if not security.USERNAME_RE.match(body.username):
        raise HTTPException(422, "Username must be 3-32 letters, digits, dot, dash or underscore.")
    problems = security.password_problems(body.password, body.username)
    if problems:
        raise HTTPException(422, "Password needs: " + ", ".join(problems) + ".")
    if db.one(conn, "SELECT 1 FROM users WHERE username=?", (body.username,)):
        raise HTTPException(409, "That username is not available.")
    cur = conn.execute("INSERT INTO users (username, pw_hash, role, created) VALUES (?,?,?,?)", (body.username, crypto.hash_password(body.password), body.role, time.time()))
    conn.commit()
    audit.log("admin.user_created", "medium", f"user:{cur.lastrowid} role={body.role}", actor(user), ip_of(request), conn=conn)
    return {"id": cur.lastrowid}


@router.patch("/users/{user_id}")
def patch_user(user_id: int, body: UserPatch, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    target = db.one(conn, "SELECT * FROM users WHERE id=? AND deleted IS NULL", (user_id,))
    if not target:
        raise HTTPException(404, "User not found.")
    if body.role:
        admins = conn.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND deleted IS NULL").fetchone()[0]
        if target["role"] == "admin" and body.role != "admin" and admins <= 1:
            raise HTTPException(409, "At least one administrator must remain.")
        conn.execute("UPDATE users SET role=?, base_role='', role_until=0 WHERE id=?", (body.role, user_id))
        audit.log("admin.role_changed", "high", f"user:{user_id} -> {body.role}", actor(user), ip_of(request), conn=conn)
        lifecycle.record(conn, "user", user_id, actor(user), "updated", {"role": [target["role"], body.role]})
    if body.unlock:
        conn.execute("UPDATE users SET failed=0, locked_until=0 WHERE id=?", (user_id,))
        audit.log("admin.account_unlocked", "medium", f"user:{user_id}", actor(user), ip_of(request), conn=conn)
    conn.commit()
    return {"ok": True}


@router.post("/users/{user_id}/reset-mfa")
def reset_mfa(user_id: int, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    """Recovery for a lost authenticator: removes the TOTP secret and recovery codes, signs the user out everywhere."""
    if not db.one(conn, "SELECT 1 FROM users WHERE id=?", (user_id,)):
        raise HTTPException(404, "User not found.")
    conn.execute("UPDATE users SET mfa_enabled=0, totp_sealed=NULL, last_totp_step=0 WHERE id=?", (user_id,))
    conn.execute("DELETE FROM backup_codes WHERE user_id=?", (user_id,))
    conn.execute("DELETE FROM passkeys WHERE user_id=?", (user_id,))  # a reset clears every second factor
    conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
    conn.commit()
    audit.log("admin.mfa_reset", "high", f"user:{user_id}", actor(user), ip_of(request), conn=conn)
    lifecycle.record(conn, "user", user_id, actor(user), "updated", {"two_step": "reset by an administrator"})
    return {"ok": True}


class DisableIn(BaseModel):
    reason: str = Field(min_length=3, max_length=200)
    until: Optional[float] = None  # when it switches itself back on; empty = until an administrator does


class ExpiryIn(BaseModel):
    expires: Optional[float] = None  # when the account stops working; empty = never


def _active_admins(conn) -> int:
    return len([u for u in db.rows(conn, "SELECT * FROM users WHERE role='admin' AND deleted IS NULL") if not security.is_disabled(u)])


@router.post("/users/{user_id}/disable")
def disable_user(user_id: int, body: DisableIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    """Switch an account off without deleting it (leave, investigation): it cannot sign in, its sessions and tokens stop working, everything else is kept."""
    target = db.one(conn, "SELECT * FROM users WHERE id=? AND deleted IS NULL", (user_id,))
    if not target:
        raise HTTPException(404, "User not found.")
    if user_id == user["id"]:
        raise HTTPException(409, "You cannot switch off your own account.")
    if body.until is not None and body.until <= time.time():
        raise HTTPException(422, "The return date must be in the future.")
    if target["role"] == "admin" and not security.is_disabled(target) and _active_admins(conn) <= 1:
        raise HTTPException(409, "At least one administrator must remain switched on.")
    conn.execute("UPDATE users SET disabled=1, disabled_until=?, disabled_reason=? WHERE id=?", (body.until or 0, body.reason.strip(), user_id))
    conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
    conn.commit()
    audit.log("admin.account_disabled", "high", f"user:{user_id} until={body.until or 'manual'} reason={body.reason.strip()[:80]}", actor(user), ip_of(request), conn=conn)
    lifecycle.record(conn, "user", user_id, actor(user), "updated", {"account": "switched off", "reason": body.reason.strip()})
    return {"ok": True}


@router.post("/users/{user_id}/enable")
def enable_user(user_id: int, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    target = db.one(conn, "SELECT * FROM users WHERE id=? AND deleted IS NULL", (user_id,))
    if not target:
        raise HTTPException(404, "User not found.")
    conn.execute("UPDATE users SET disabled=0, disabled_until=0, disabled_reason='' WHERE id=?", (user_id,))
    if target["expires"] and target["expires"] <= time.time():
        conn.execute("UPDATE users SET expires=0 WHERE id=?", (user_id,))  # switching back on after the end date lifts the end date
    conn.commit()
    audit.log("admin.account_enabled", "medium", f"user:{user_id}", actor(user), ip_of(request), conn=conn)
    lifecycle.record(conn, "user", user_id, actor(user), "updated", {"account": "switched on"})
    return {"ok": True}


@router.put("/users/{user_id}/expiry")
def set_expiry(user_id: int, body: ExpiryIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    """An end date for temporary people (a contractor, a student, an intern): the account stops working by itself."""
    target = db.one(conn, "SELECT * FROM users WHERE id=? AND deleted IS NULL", (user_id,))
    if not target:
        raise HTTPException(404, "User not found.")
    if body.expires is not None and body.expires <= time.time():
        raise HTTPException(422, "The end date must be in the future.")
    if body.expires and user_id == user["id"]:
        raise HTTPException(409, "You cannot put an end date on your own account.")
    conn.execute("UPDATE users SET expires=? WHERE id=?", (body.expires or 0, user_id))
    conn.commit()
    audit.log("admin.account_expiry", "medium", f"user:{user_id} expires={body.expires or 'never'}", actor(user), ip_of(request), conn=conn)
    lifecycle.record(conn, "user", user_id, actor(user), "updated", {"ends": body.expires or "never"})
    return {"ok": True}


@router.post("/users/{user_id}/sign-out")
def sign_out_user(user_id: int, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    """Ends every open session of one account (a lost laptop, a suspected takeover) without touching the password or two-step."""
    if not db.one(conn, "SELECT 1 FROM users WHERE id=? AND deleted IS NULL", (user_id,)):
        raise HTTPException(404, "User not found.")
    n = conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,)).rowcount
    conn.commit()
    audit.log("admin.sessions_ended", "medium", f"user:{user_id} sessions={n}", actor(user), ip_of(request), conn=conn)
    return {"ended": n}


class ResetPw(BaseModel):
    password: str = Field(max_length=128)


@router.post("/users/{user_id}/reset-password")
def reset_password(user_id: int, body: ResetPw, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    target = db.one(conn, "SELECT * FROM users WHERE id=?", (user_id,))
    if not target:
        raise HTTPException(404, "User not found.")
    problems = security.password_problems(body.password, target["username"])
    if problems:
        raise HTTPException(422, "Password needs: " + ", ".join(problems) + ".")
    conn.execute("UPDATE users SET pw_hash=?, must_change=1, failed=0, locked_until=0 WHERE id=?", (crypto.hash_password(body.password), user_id))
    conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
    conn.commit()
    audit.log("admin.password_reset", "high", f"user:{user_id}; change forced at next sign-in", actor(user), ip_of(request), conn=conn)
    lifecycle.record(conn, "user", user_id, actor(user), "updated", {"password": "reset by an administrator"})
    return {"ok": True}


@router.delete("/users/{user_id}")
def del_user(user_id: int, request: Request, reason: str = "", user=Depends(require("admin")), conn=Depends(db.get_conn)):
    """Deactivates the account: it cannot sign in, its sessions end, and it moves to the trash for 30 days, where an administrator can restore it."""
    if user_id == user["id"]:
        raise HTTPException(409, "You cannot delete your own account.")
    if len(reason.strip()) < 5:
        raise HTTPException(422, "Give a reason of at least 5 characters; it is recorded in the account's history.")
    target = db.one(conn, "SELECT role FROM users WHERE id=? AND deleted IS NULL", (user_id,))
    if not target:
        raise HTTPException(404, "User not found.")
    if target["role"] == "admin" and conn.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND deleted IS NULL AND id != ?", (user_id,)).fetchone()[0] < 1:
        raise HTTPException(409, "At least one administrator must remain.")
    lifecycle.soft_delete(conn, "user", user_id, actor(user), reason.strip()[:200])
    conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
    conn.commit()
    audit.log("admin.user_deleted", "high", f"user:{user_id} deactivated and moved to the trash: {reason.strip()[:80]}", actor(user), ip_of(request), conn=conn)
    return {"ok": True, "trashed": True}


@router.delete("/incidents/{incident_id}")
def del_incident(incident_id: int, request: Request, reason: str = "", user=Depends(require("admin")), conn=Depends(db.get_conn)):
    """Moves an incident to the trash. Its reporting clocks stop being tracked while it is there, so a reason is required and kept in its history."""
    if len(reason.strip()) < 5:
        raise HTTPException(422, "Give a reason of at least 5 characters; it is recorded in the incident's history.")
    if not lifecycle.soft_delete(conn, "incident", incident_id, actor(user), reason.strip()[:200]):
        raise HTTPException(404, "Incident not found.")
    audit.log("incident.deleted", "high", f"incident {incident_id} moved to the trash: {reason.strip()[:80]}", actor(user), ip_of(request), conn=conn)
    return {"ok": True, "trashed": True}


# ------------------------------------------------------------- firewall / posture
@router.get("/blocked")
def blocked(user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    return db.rows(conn, "SELECT * FROM blocked_ips WHERE until > ? ORDER BY until DESC", (time.time(),))


class IpIn(BaseModel):
    ip: str = Field(max_length=64)


@router.post("/blocked/unblock")
def unblock(body: IpIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    conn.execute("DELETE FROM blocked_ips WHERE ip=?", (body.ip,))
    conn.commit()
    shield.unblock_ip(body.ip)
    audit.log("admin.ip_unblocked", "medium", body.ip, actor(user), ip_of(request), conn=conn)
    return {"ok": True}


@router.get("/security/posture")
def posture(request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    chain = audit.verify_chain(conn)
    priv = db.one(conn, "SELECT COUNT(*) c, COALESCE(SUM(CASE WHEN mfa_enabled=1 OR sso=1 OR id IN (SELECT user_id FROM passkeys) THEN 1 ELSE 0 END),0) m FROM users WHERE role IN ('admin','analyst')")
    blocked_n = db.one(conn, "SELECT COUNT(*) c FROM blocked_ips WHERE until > ?", (time.time(),))["c"]
    https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
    checks = [
        ("Passwords", "bcrypt + secret pepper, 10+ chars, lockout after 5 failures", True),
        ("MFA", f"a second factor (authenticator app, passkey or SSO) for {priv['m']} of {priv['c']} privileged accounts", priv["c"] == priv["m"]),
        ("Sessions", "HttpOnly, SameSite=Strict cookie, hashed at rest, 30 min idle / 8 h absolute", True),
        ("CSRF", "per-session token + custom header on every write", True),
        ("Encryption at rest", "AES-256-GCM for TOTP and device secrets", True),
        ("Transport", "HTTPS in use" if https else "HTTP (start with SECUREAPP_TLS=1 for HTTPS + HSTS)", https),
        ("Security headers", "CSP, X-Frame-Options, nosniff, Referrer-Policy, COOP/CORP", True),
        ("Rate limiting", f"{config.RATE_GLOBAL[0]}/min global, {config.RATE_AUTH[0]}/min on auth endpoints", True),
        ("Intrusion detection", f"SQLi / XSS / traversal / cmd-injection signatures; {blocked_n} IP(s) blocked now", True),
        ("Audit trail", f"hash chain intact over {chain['count']} entries" if chain["ok"] else f"BROKEN at entry {chain['broken_id']}", chain["ok"]),
        ("Signing", f"Ed25519 key fingerprint {crypto.key_fingerprint()}", True),
        ("Runtime", f"Python {platform.python_version()}, cryptography {cryptography.__version__}" + ("" if sys.version_info >= (3, 11) else " (older than 3.11: no longer supported, and some packages cannot get their security fixes)"), sys.version_info >= (3, 11)),
    ]
    return [{"name": n, "detail": d, "ok": ok} for n, d, ok in checks]


@router.get("/report/package")
def report_package(request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    """ZIP with the PDF, the full data behind it, the Ed25519 signature and the public key: verifiable offline."""
    data = report.build_package(conn, user["username"])
    audit.log("report.package", "info", "signed report package", actor(user), ip_of(request), conn=conn)
    return Response(data, media_type="application/zip", headers={"Content-Disposition": "attachment; filename=aegis-report-package.zip"})


@router.get("/report/pdf")
def pdf_report(request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    data = report.build(conn, user["username"])
    audit.log("report.generated", "info", "PDF report", actor(user), ip_of(request), conn=conn)
    return Response(data, media_type="application/pdf", headers={"Content-Disposition": "attachment; filename=aegis-security-report.pdf"})


# ------------------------------------------------------------------ models / legal
@router.get("/ml/models")
def ml_models(user=Depends(require("viewer"))):
    return ml.status()


@router.get("/legal/clocks")
def legal_clocks(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    """The incident deadlines with their legal basis, when each came into force, and who has reviewed them."""
    return {"clocks": legal.clock_rules(), "reviewed_by": legal_review.headline(conn), "version": kb.LEGAL_META["version"], "last_reviewed": kb.LEGAL_META["last_reviewed"]}


@router.get("/legal/scenarios")
def legal_scenarios(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    org = engine.get_org(conn) or {"kind": "college", "tags": []}
    defaults = {"personal_data": "personal_data" in org["tags"], "children": "children_data" in org["tags"], "health": "health_data" in org["tags"],
                "cards": False, "financial_loss": False, "ongoing": False, "affected_count": "unknown"}
    return {"scenarios": [{"id": k, **{x: v[x] for x in ("title", "summary", "facts")}} for k, v in legal.SCENARIOS.items()],
            "facts": legal.FACT_LABELS, "defaults": defaults,
            "content": {**kb.LEGAL_META, "reviewed_by": legal_review.headline(conn)}}


class AdviseIn(BaseModel):
    scenario: str = Field(max_length=40)
    facts: dict[str, bool | str] = Field(default_factory=dict, max_length=20)
    discovered_at: Optional[float] = None


@router.post("/legal/advise")
def legal_advise(body: AdviseIn, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    if body.scenario not in legal.SCENARIOS:
        raise HTTPException(404, "Unknown scenario.")
    facts = {k: v for k, v in body.facts.items() if k in legal.FACT_LABELS and isinstance(v, bool)}
    facts["affected_count"] = body.facts.get("affected_count") if body.facts.get("affected_count") in ("unknown", "under_100", "100_10000", "over_10000") else "unknown"
    org = engine.get_org(conn)
    audit.log("framework.legal_guidance", "info", body.scenario, actor(user), ip_of(request), conn=conn)
    return legal.advise(body.scenario, facts, body.discovered_at, org["name"] if org else "the organisation")


class AskIn(BaseModel):
    q: str = Field(min_length=3, max_length=300)


@router.post("/legal/ask")
def legal_ask(body: AskIn, user=Depends(require("viewer"))):
    return {"answers": legal.ask(body.q), "disclaimer": legal.DISCLAIMER}


@router.get("/legal/from-incident/{incident_id}")
def legal_from_incident(incident_id: int, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    inc = db.one(conn, "SELECT * FROM incidents WHERE id=? AND deleted IS NULL", (incident_id,))
    if not inc:
        raise HTTPException(404, "Incident not found.")
    rule = (db.one(conn, "SELECT rule FROM alerts WHERE incident_id=? ORDER BY id LIMIT 1", (incident_id,)) or {}).get("rule", "")
    org = engine.get_org(conn) or {"tags": []}
    return {"scenario": legal.RULE_TO_SCENARIO.get(rule, "data_breach"), "discovered_at": inc["ts_open"],
            "facts": {"personal_data": bool(inc["personal_data"]), "children": "children_data" in org["tags"], "health": "health_data" in org["tags"],
                      "cards": "payments" in org["tags"] and rule == "card_testing", "financial_loss": False, "ongoing": inc["status"] == "open", "affected_count": "unknown"}}
