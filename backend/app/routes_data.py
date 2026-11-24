"""Data lifecycle and recovery: incident attachments, encrypted backups and restore, trash and change history,
per-role dashboards, and model-drift reporting."""
import csv
import hashlib
import io
import json
import time
import urllib.parse
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from . import audit, backup, confirmtoken, crypto, db, drift, legal_review, lifecycle, security, siem, uploads
from .security import actor, ip_of, require

router = APIRouter(prefix="/api", tags=["data"])


def _log(request, user, conn, event, detail, sev="low"):
    audit.log(event, sev, detail, actor(user), ip_of(request), conn=conn)


def _who(user) -> str:
    """The name shown next to a file or a change: people read names, not user ids."""
    try:
        return user["username"] or actor(user)
    except (KeyError, TypeError):
        return actor(user)


# ============================================================ incident attachments
def record_infected(conn, request, user, incident_id: int, name: str, data: bytes, e) -> None:
    """The scanner refused a file: keep the fact (name, hash, signature) but never the bytes, tell the SIEM, and write the audit trail."""
    digest = hashlib.sha256(data).hexdigest()
    conn.execute("INSERT INTO blocked_uploads (incident_id,name,size,sha256,signature,ts,by) VALUES (?,?,?,?,?,?,?)", (incident_id, name, len(data), digest, e.signature, time.time(), _who(user)))
    conn.commit()
    siem.ingest("endpoint", "av.detected", 3, _who(user), ip_of(request), f"ClamAV flagged an upload to incident {incident_id}: {name} ({e.signature})",
                {"name": name, "signature": e.signature, "sha256": digest, "incident": incident_id})
    _log(request, user, conn, "data.upload_blocked_malware", f"incident {incident_id}: {name} {e.signature} sha256={digest[:16]}", "high")


@router.post("/incidents/{incident_id}/attachments")
async def add_attachment(incident_id: int, request: Request, name: str, note: str = "", user=Depends(require("analyst"))):
    """Attach a file to an incident case (raw body, same checks as evidence uploads: allow-listed type, content check, optional ClamAV, encrypted at rest)."""
    data = await request.body()
    if len(note) > 400:
        raise HTTPException(422, "Note too long.")
    conn = db.connect()
    try:
        inc = db.one(conn, "SELECT id, status FROM incidents WHERE id=? AND deleted IS NULL", (incident_id,))
        if not inc:
            raise HTTPException(404, "Incident not found.")
        try:
            clean = uploads.clean_name(name)
            ext = uploads.extension(clean)
            uploads.check_content(ext, data)
            verdict = uploads.scan(data)
        except uploads.Infected as e:
            record_infected(conn, request, user, incident_id, clean, data, e)
            raise HTTPException(422, str(e))
        except uploads.Rejected as e:
            _log(request, user, conn, "data.upload_rejected", f"incident {incident_id}: {str(e)[:120]}", "medium")
            raise HTTPException(422, str(e))
        stored, digest = uploads.write(data)
        try:
            cur = conn.execute("INSERT INTO incident_files (incident_id,name,size,mime,sha256,stored,scanned,note,added,by) VALUES (?,?,?,?,?,?,?,?,?,?)",
                               (incident_id, clean, len(data), uploads.ALLOWED[ext][0], digest, stored, verdict, note, time.time(), _who(user)))
            conn.commit()
        except Exception:
            uploads.remove(stored)
            raise
        _log(request, user, conn, "data.file_uploaded", f"incident {incident_id}: {clean} {len(data)} bytes sha256={digest[:16]} scan={verdict}")
        return {"id": cur.lastrowid, "sha256": digest, "scanned": verdict}
    finally:
        conn.close()


def attachments_for(conn, incident_id: int) -> list:
    return db.rows(conn, "SELECT id, name, size, sha256, scanned, note, added, by FROM incident_files WHERE incident_id=? ORDER BY id", (incident_id,))


@router.get("/incident-files/{fid}")
def download_attachment(fid: int, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    f = db.one(conn, "SELECT * FROM incident_files WHERE id=?", (fid,))
    if not f:
        raise HTTPException(404, "No such file.")
    try:
        data = uploads.read(f["stored"])
    except Exception:
        _log(request, user, conn, "forensics.file_unreadable", f"incident file {fid} could not be decrypted", "critical")
        raise HTTPException(409, "The stored file failed its integrity check and cannot be served.")
    if hashlib.sha256(data).hexdigest() != f["sha256"]:
        _log(request, user, conn, "forensics.file_hash_mismatch", f"incident file {fid} no longer matches its recorded hash", "critical")
        raise HTTPException(409, "The stored file no longer matches its recorded hash and cannot be served.")
    _log(request, user, conn, "data.file_downloaded", f"incident file {fid} {f['name'][:60]}", "info")
    return Response(data, media_type=f["mime"], headers={"Content-Disposition": f"attachment; filename*=UTF-8''{urllib.parse.quote(f['name'])}",
                                                         "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"})


@router.delete("/incident-files/{fid}")
def delete_attachment(fid: int, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    f = db.one(conn, "SELECT * FROM incident_files WHERE id=?", (fid,))
    if not f:
        raise HTTPException(404, "No such file.")
    inc = db.one(conn, "SELECT status FROM incidents WHERE id=?", (f["incident_id"],))
    if inc and inc["status"] == "closed" and user["role"] != "admin":
        raise HTTPException(403, "Files on a closed incident are evidence; only an administrator can remove them.")
    uploads.remove(f["stored"])
    conn.execute("DELETE FROM incident_files WHERE id=?", (fid,))
    conn.commit()
    _log(request, user, conn, "data.file_removed", f"incident {f['incident_id']}: {f['name'][:60]} sha256={f['sha256'][:16]}", "medium")
    return {"ok": True}


# ============================================================ trash and history
@router.get("/trash")
def trash(user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    items = [i for i in lifecycle.trash(conn) if i["kind"] != "user" or user["role"] == "admin"]  # deactivated accounts are for administrators only
    return {"items": items, "keep_days": lifecycle.TRASH_DAYS}


def _kind(kind: str) -> str:
    if kind not in lifecycle.KINDS:
        raise HTTPException(404, "Unknown record type.")
    return kind


@router.post("/trash/{kind}/{rec_id}/restore")
def restore_item(kind: str, rec_id: int, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    if _kind(kind) in ("user", "incident") and user["role"] != "admin":
        raise HTTPException(403, "Only an administrator can restore that.")
    if not lifecycle.restore(conn, _kind(kind), rec_id, actor(user)):
        raise HTTPException(404, "That item is not in the trash.")
    _log(request, user, conn, "data.restored_from_trash", f"{kind} {rec_id}")
    return {"ok": True}


@router.delete("/trash/{kind}/{rec_id}")
def purge_item(kind: str, rec_id: int, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    if not lifecycle.purge_one(conn, _kind(kind), rec_id):
        raise HTTPException(404, "That item is not in the trash.")
    _log(request, user, conn, "data.purged", f"{kind} {rec_id} deleted for good", "medium")
    return {"ok": True}


@router.get("/history/{kind}/{rec_id}")
def record_history(kind: str, rec_id: int, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    if _kind(kind) == "user" and user["role"] != "admin":
        raise HTTPException(403, "Only an administrator can see an account's history.")
    names = {f"user:{u['id']}": u["username"] for u in db.rows(conn, "SELECT id, username FROM users")}
    rows = lifecycle.history(conn, _kind(kind), rec_id)
    for r in rows:
        r["actor"] = names.get(r["actor"], r["actor"])
    return rows


# ============================================================ encrypted backup and restore
class BackupIn(BaseModel):
    passphrase: str = Field(min_length=1, max_length=200)
    password: str = Field(default="", max_length=200)


def _reauth(conn, user, password: str) -> None:
    """Confirm it is the account holder: their password, or a single-use token from /api/auth/confirm (passkey, authenticator code, e-mail or phone code)."""
    if confirmtoken.consume(conn, user["id"], password):
        return
    fresh = db.one(conn, "SELECT pw_hash, sso FROM users WHERE id=?", (user["id"],))
    if fresh and fresh["sso"]:
        return  # a single-sign-on account has no local password to confirm
    if not fresh or not password or not crypto.verify_password(password, fresh["pw_hash"]):
        raise HTTPException(403, "Confirmation failed. Confirm it is you again.")


def _sqlite_only():
    if db.IS_PG:
        raise HTTPException(501, "This install uses PostgreSQL. Back it up with pg_dump (see the README); in-app backups cover SQLite installs only.")


@router.post("/admin/backup/encrypted")
def encrypted_backup(body: BackupIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    _sqlite_only()
    _reauth(conn, user, body.password)
    try:
        blob, manifest = backup.create(conn, body.passphrase)
    except backup.BackupError as e:
        raise HTTPException(422, str(e))
    _log(request, user, conn, "admin.backup_encrypted", f"{len(blob)} bytes, {manifest['uploads']} files, keys {manifest['keys']}", "high")
    name = time.strftime("aegis-backup-%Y%m%d-%H%M%S.aegisbak")
    return Response(blob, media_type="application/octet-stream", headers={"Content-Disposition": f"attachment; filename={name}", "Cache-Control": "no-store"})


@router.post("/admin/restore")
async def restore(request: Request, confirm: str = "", user=Depends(require("admin"))):
    """Raw body is the backup file. Without confirm=RESTORE this only checks the file and reports what is in it."""
    _sqlite_only()
    blob = await request.body()
    passphrase = request.headers.get("x-backup-passphrase", "")
    password = request.headers.get("x-confirm-password", "")
    conn = db.connect()
    try:
        _reauth(conn, user, password)
        try:
            manifest, members = backup.open_archive(blob, passphrase)
            summary = backup.inspect_database(members["database.sqlite"])
        except backup.BackupError as e:
            _log(request, user, conn, "admin.restore_rejected", str(e)[:120], "high")
            raise HTTPException(422, str(e))
        info = {"created": manifest["created"], "uploads": manifest["uploads"], "keys": manifest["keys"], **summary}
        if confirm != "RESTORE":
            return {"applied": False, **info}
        sid = request.cookies.get(security.COOKIE)
        mine = db.one(conn, "SELECT * FROM sessions WHERE sid_hash=?", (security._hash(sid),)) if sid else None
        me = db.one(conn, "SELECT id, username FROM users WHERE id=?", (user["id"],))
        result = backup.apply(conn, manifest, members)
        conn.close()
        conn = db.connect()
        db.init()  # a backup from an older version gets the newer columns and tables
        # Sessions in the restored data are dropped: one revoked after the backup was made must not come back. The administrator doing the
        # restore keeps theirs when the same account exists in the restored data, so they are not thrown out of the page they are using.
        conn.execute("DELETE FROM sessions")
        same = mine and me and db.one(conn, "SELECT 1 AS ok FROM users WHERE id=? AND username=? AND role='admin'", (me["id"], me["username"]))
        if same:
            conn.execute("INSERT INTO sessions (sid_hash, user_id, csrf, created, last_seen, pending_mfa) VALUES (?,?,?,?,?,0)",
                         (mine["sid_hash"], mine["user_id"], mine["csrf"], mine["created"], time.time()))
        conn.commit()
        result["relogin"] = not same
        audit.log("admin.restored", "critical", f"restored a backup made {time.strftime('%Y-%m-%d %H:%M', time.localtime(manifest['created']))}; previous state kept in {result['kept_aside']}",
                  actor(user), ip_of(request), conn=conn)
        return {"applied": True, **info, **result, "credentials_rolled_back": True}
    finally:
        conn.close()


# ============================================================ dashboards per role
WIDGETS = [
    {"id": "urgent", "title": "Reporting deadline banner", "desc": "Shows the incident with the nearest CERT-In or DPDP deadline."},
    {"id": "next", "title": "Do this next", "desc": "The most useful things to do right now, in order."},
    {"id": "kpis", "title": "Posture, maturity, risk and legal", "desc": "The four headline figures."},
    {"id": "domains", "title": "Domains, risk heatmap and top risks", "desc": "Where the organisation is strong or weak."},
    {"id": "detections", "title": "Detections and roadmap", "desc": "Latest SIEM alerts and the next best actions."},
    {"id": "extras", "title": "Operations strip", "desc": "Open tasks, overdue items and reminders."},
]
DEFAULTS = {
    "admin": {"order": ["urgent", "next", "kpis", "domains", "detections", "extras"], "hidden": []},
    "analyst": {"order": ["urgent", "detections", "next", "kpis", "domains", "extras"], "hidden": []},
    "viewer": {"order": ["urgent", "kpis", "domains", "next", "detections", "extras"], "hidden": ["extras"]},
}
IDS = [w["id"] for w in WIDGETS]


class LayoutIn(BaseModel):
    order: list[Literal["urgent", "next", "kpis", "domains", "detections", "extras"]] = Field(max_length=6)
    hidden: list[Literal["urgent", "next", "kpis", "domains", "detections", "extras"]] = Field(default_factory=list, max_length=6)


def _normal(order, hidden) -> dict:
    seen = []
    for w in list(order) + IDS:  # unknown ids dropped, missing ones appended so a new widget never vanishes
        if w in IDS and w not in seen:
            seen.append(w)
    return {"order": seen, "hidden": [w for w in IDS if w in set(hidden)]}


def _stored(conn, key):
    r = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    if not r:
        return None
    try:
        v = json.loads(r["value"])
        return _normal(v.get("order", []), v.get("hidden", []))
    except (ValueError, AttributeError):
        return None


def layout_for(conn, user) -> tuple:
    mine = _stored(conn, f"dash:user:{user['id']}")
    if mine:
        return mine, "you"
    role = _stored(conn, f"dash:role:{user['role']}")
    if role:
        return role, "role"
    return _normal(**DEFAULTS[user["role"]]), "default"


@router.get("/dashboard")
def get_dashboard(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    layout, source = layout_for(conn, user)
    roles = {r: (_stored(conn, f"dash:role:{r}") or _normal(**DEFAULTS[r])) for r in DEFAULTS} if user["role"] == "admin" else None
    return {"layout": layout, "source": source, "widgets": WIDGETS, "role_layouts": roles}


@router.put("/dashboard")
def set_dashboard(body: LayoutIn, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (f"dash:user:{user['id']}", json.dumps(_normal(body.order, body.hidden))))
    conn.commit()
    return get_dashboard(user, conn)


@router.delete("/dashboard")
def reset_dashboard(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    conn.execute("DELETE FROM settings WHERE key=?", (f"dash:user:{user['id']}",))
    conn.commit()
    return get_dashboard(user, conn)


@router.put("/dashboard/role/{role}")
def set_role_dashboard(role: Literal["viewer", "analyst", "admin"], body: LayoutIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (f"dash:role:{role}", json.dumps(_normal(body.order, body.hidden))))
    conn.commit()
    _log(request, user, conn, "admin.dashboard_default_changed", f"default overview for {role}")
    return get_dashboard(user, conn)


@router.delete("/dashboard/role/{role}")
def reset_role_dashboard(role: Literal["viewer", "analyst", "admin"], request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    conn.execute("DELETE FROM settings WHERE key=?", (f"dash:role:{role}",))
    conn.commit()
    _log(request, user, conn, "admin.dashboard_default_changed", f"default overview for {role} reset")
    return get_dashboard(user, conn)


# ============================================================ model drift
@router.get("/models/drift")
def model_drift(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    return drift.report(conn)


# ============================================================ counsel review of the legal content
class ReviewIn(BaseModel):
    kind: Literal["law", "faq", "exposure"]
    ids: list[str] = Field(min_length=1, max_length=120)
    reviewer: str = Field(min_length=3, max_length=120)
    outcome: Literal["approved", "changes_needed", "not_applicable"]
    note: str = Field(default="", max_length=600)


@router.get("/legal/review")
def legal_review_status(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    return legal_review.status(conn)


@router.post("/legal/review")
def legal_review_record(body: ReviewIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    """An administrator records a reviewer's verdict on one or more items. Changes-needed verdicts need a note saying what to change."""
    if body.outcome == "changes_needed" and len(body.note.strip()) < 5:
        raise HTTPException(422, "Say what needs to change.")
    for i in body.ids:
        try:
            legal_review.record(conn, body.kind, i, body.reviewer.strip(), body.outcome, body.note.strip(), _who(user))
        except KeyError:
            raise HTTPException(404, f"No such item: {i[:40]}")
    _log(request, user, conn, "legal.review_recorded", f"{len(body.ids)} {body.kind} item(s) {body.outcome} by {body.reviewer.strip()[:60]}", "medium")
    return legal_review.status(conn)


@router.get("/legal/review/export")
def legal_review_export(request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    """A spreadsheet to hand to counsel: every item with its source and the drafter's doubts, and empty columns for the verdict."""
    buf = io.StringIO()
    csv.writer(buf).writerows(legal_review.csv_rows())
    _log(request, user, conn, "legal.review_pack_exported", "review pack downloaded", "info")
    return Response("\ufeff" + buf.getvalue(), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": "attachment; filename=aegis-legal-review-pack.csv", "Cache-Control": "no-store"})
