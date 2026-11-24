"""Account governance: invitations, bulk import and bulk actions, dormant accounts, the leaver checklist, time-limited roles, the emergency (break-glass) account,
access reviews, and the privacy requests people make about their own data."""
import csv
import hashlib
import io
import json
import re
import secrets
import threading
import time
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field

from . import audit, config, crypto, db, lifecycle, mailtpl, mfa, notify, security
from .routes_ops import DisableIn, UserPatch, disable_user, enable_user, patch_user, sign_out_user, _active_admins
from .security import actor, ip_of, require

router = APIRouter(prefix="/api", tags=["access"])
public = APIRouter(prefix="/api/auth", tags=["invitations"])
Role = Literal["viewer", "analyst", "admin"]
RANK = {"viewer": 0, "analyst": 1, "admin": 2}
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$")


def _h(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _setting(conn, key: str, default: str = "") -> str:
    r = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return r["value"] if r else default


def _put_setting(conn, key: str, value: str) -> None:
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (key, value))
    conn.commit()


def _target(conn, uid: int) -> dict:
    t = db.one(conn, "SELECT * FROM users WHERE id=? AND deleted IS NULL", (uid,))
    if not t:
        raise HTTPException(404, "User not found.")
    return t


def _csv_safe(v) -> str:
    v = "" if v is None else str(v)
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v  # a spreadsheet must not run a typed value as a formula


# ======================================================================= invitations
class InviteIn(BaseModel):
    username: str = Field(max_length=32)
    email: str = Field(default="", max_length=254)
    role: Role = "viewer"
    days: int = Field(default=7, ge=1, le=30)
    base: str = Field(default="", max_length=200)  # the address the administrator is using, for the link in the e-mail when no public address is configured


def _base(given: str) -> str:
    b = (config.PUBLIC_URL or given or "").rstrip("/")
    return b if b.startswith(("http://", "https://")) else ""


def _mail_invite(conn, to: str, username: str, link: str, days: int, by: str) -> bool:
    """Send the invitation in the background. False when no mail server is set up (the administrator then hands the link over)."""
    if not (to and link and mfa.smtp_ready(conn)):
        return False
    cfg = notify.load(conn)

    def go():
        try:
            subject = "You have been invited to Aegis"
            text = f"{by} has invited you to Aegis as {username}.\n\nChoose your password here (the link works once and expires in {days} days):\n{link}\n\nIf you were not expecting this, ignore this message."
            html = mailtpl._shell("Set your password to start using Aegis", "Invitation", "info", "You have been invited to Aegis",
                                  f"{by} created an account for you named <b>{username}</b>. Choose a password to start.",
                                  mailtpl._button("Choose your password", link, "info") + f"<p style='font-size:12px;color:#667'>The link works once and expires in {days} days.</p>",
                                  "You are receiving this because an administrator entered your e-mail address.")
            notify.send_mail(cfg, [to], subject, text, html=html)
        except Exception:
            pass

    threading.Thread(target=go, daemon=True, name="invite-mail").start()
    return True


def _invite(conn, uid: int, email: str, by: str, days: int, base: str, username: str, by_name: str) -> dict:
    conn.execute("DELETE FROM invites WHERE user_id=? AND used IS NULL", (uid,))  # a new link replaces the old one
    token = "inv_" + secrets.token_urlsafe(32)
    emailed = _mail_invite(conn, email, username, f"{base}/invite/{token}" if base else "", days, by_name)
    conn.execute("INSERT INTO invites (user_id, token_hash, email, created, expires, emailed, by) VALUES (?,?,?,?,?,?,?)", (uid, _h(token), email, time.time(), time.time() + days * 86400, int(emailed), by))
    conn.commit()
    return {"link": f"{base}/invite/{token}" if base else f"/invite/{token}", "emailed": emailed, "expires": time.time() + days * 86400}


def _create_invited(conn, body, user, request) -> dict:
    username, email = body.username.strip(), body.email.strip()
    if not security.USERNAME_RE.match(username):
        raise HTTPException(422, "Username must be 3-32 letters, digits, dot, dash or underscore.")
    if email and not EMAIL_RE.match(email):
        raise HTTPException(422, "That does not look like an e-mail address.")
    if db.one(conn, "SELECT 1 FROM users WHERE username=?", (username,)):
        raise HTTPException(409, "That username is not available.")
    cur = conn.execute("INSERT INTO users (username, pw_hash, role, created, email) VALUES (?,?,?,?,?)", (username, crypto.hash_password(secrets.token_urlsafe(32)), body.role, time.time(), email))
    conn.commit()
    uid = cur.lastrowid
    out = _invite(conn, uid, email, actor(user), body.days, _base(body.base), username, user["username"])
    audit.log("admin.user_invited", "medium", f"user:{uid} role={body.role} {'e-mailed' if out['emailed'] else 'link handed over'}", actor(user), ip_of(request), conn=conn)
    return {"id": uid, "username": username, **out}


@router.post("/users/invite")
def invite_user(body: InviteIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    """Create the account without a password the administrator has to invent: the person gets a one-time link and chooses their own."""
    return _create_invited(conn, body, user, request)


@router.post("/users/{user_id}/reinvite")
def reinvite(user_id: int, request: Request, base: str = "", days: int = 7, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    t = _target(conn, user_id)
    if not db.one(conn, "SELECT 1 FROM invites WHERE user_id=? AND used IS NULL", (user_id,)):
        raise HTTPException(409, "This person has already accepted their invitation.")
    out = _invite(conn, user_id, t.get("email", ""), actor(user), max(1, min(30, days)), _base(base), t["username"], user["username"])
    audit.log("admin.invite_resent", "low", f"user:{user_id}", actor(user), ip_of(request), conn=conn)
    return out


@public.get("/invite/{token}")
def invite_preview(token: str, conn=Depends(db.get_conn)):
    row = db.one(conn, "SELECT * FROM invites WHERE token_hash=? AND used IS NULL AND expires > ?", (_h(token), time.time()))
    u = row and db.one(conn, "SELECT username, role FROM users WHERE id=? AND deleted IS NULL", (row["user_id"],))
    if not u:
        raise HTTPException(404, "This invitation link is not valid or has expired. Ask an administrator for a new one.")
    return {"username": u["username"], "role": u["role"], "expires": row["expires"]}


class AcceptIn(BaseModel):
    token: str = Field(max_length=100)
    password: str = Field(max_length=128)


@public.post("/invite/accept")
def invite_accept(body: AcceptIn, request: Request, conn=Depends(db.get_conn)):
    row = db.one(conn, "SELECT * FROM invites WHERE token_hash=? AND used IS NULL AND expires > ?", (_h(body.token), time.time()))
    u = row and db.one(conn, "SELECT * FROM users WHERE id=? AND deleted IS NULL", (row["user_id"],))
    if not u:
        raise HTTPException(404, "This invitation link is not valid or has expired. Ask an administrator for a new one.")
    problems = security.password_problems(body.password, u["username"])
    if problems:
        raise HTTPException(422, "Password needs: " + ", ".join(problems) + ".")
    conn.execute("UPDATE users SET pw_hash=?, must_change=0, failed=0 WHERE id=?", (crypto.hash_password(body.password), u["id"]))
    if row["emailed"] and row["email"] and u.get("email") == row["email"]:
        conn.execute("UPDATE users SET email_verified=1 WHERE id=?", (u["id"],))  # the link only reached them by e-mail, so the address is theirs
    conn.execute("UPDATE invites SET used=? WHERE id=?", (time.time(), row["id"]))
    conn.commit()
    audit.log("auth.invite_accepted", "medium", f"user:{u['id']}", f"user:{u['id']}", ip_of(request), conn=conn)
    return {"ok": True, "username": u["username"]}


# ======================================================================= bulk import and bulk actions
class ImportRow(BaseModel):
    username: str = Field(max_length=32)
    email: str = Field(default="", max_length=254)
    role: Role = "viewer"


class ImportIn(BaseModel):
    rows: list[ImportRow] = Field(min_length=1, max_length=200)
    days: int = Field(default=7, ge=1, le=30)
    base: str = Field(default="", max_length=200)


@router.post("/users/import")
def import_users(body: ImportIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    """Create many accounts at once from a list. Each row is checked on its own: bad rows are reported, good rows are created, and every new person gets their own invitation link."""
    results = []
    for r in body.rows:
        try:
            out = _create_invited(conn, InviteIn(username=r.username, email=r.email, role=r.role, days=body.days, base=body.base), user, request)
            results.append({"username": r.username, "ok": True, "link": out["link"], "emailed": out["emailed"], "error": ""})
        except HTTPException as e:
            results.append({"username": r.username, "ok": False, "link": "", "emailed": False, "error": str(e.detail)})
    audit.log("admin.users_imported", "medium", f"{sum(1 for x in results if x['ok'])} of {len(results)} created", actor(user), ip_of(request), conn=conn)
    return {"results": results}


class BulkIn(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=200)
    action: Literal["disable", "enable", "role", "sign-out"]
    role: Optional[Role] = None
    reason: str = Field(default="", max_length=200)


@router.post("/users/bulk")
def bulk(body: BulkIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    """Apply one action to several accounts. Every account goes through the same checks as a single change (not yourself, never the last administrator)."""
    if body.action == "disable" and len(body.reason.strip()) < 3:
        raise HTTPException(422, "Give a reason of a few words.")
    if body.action == "role" and not body.role:
        raise HTTPException(422, "Choose a role.")
    results = []
    for uid in dict.fromkeys(body.ids):
        try:
            if uid == user["id"] and body.action != "sign-out":
                raise HTTPException(409, "That is your own account.")
            if body.action == "disable":
                disable_user(uid, DisableIn(reason=body.reason.strip()), request, user, conn)
            elif body.action == "enable":
                enable_user(uid, request, user, conn)
            elif body.action == "role":
                patch_user(uid, UserPatch(role=body.role), request, user, conn)
            else:
                sign_out_user(uid, request, user, conn)
            results.append({"id": uid, "ok": True, "error": ""})
        except HTTPException as e:
            results.append({"id": uid, "ok": False, "error": str(e.detail)})
    return {"results": results}


# ======================================================================= dormant accounts
def dormant(conn, days: int) -> list:
    """Active accounts that have not signed in for `days` days (an account that never signed in counts from when it was made). The emergency account is exempt."""
    cutoff = time.time() - days * 86400
    rows = db.rows(conn, "SELECT u.id, u.username, u.role, u.created, u.disabled, u.disabled_until, u.expires, u.break_glass, "
                         "(SELECT MAX(ts) FROM login_history h WHERE h.user_id=u.id AND h.outcome IN ('success','trusted')) AS last FROM users u WHERE u.deleted IS NULL")
    return [{"id": r["id"], "username": r["username"], "role": r["role"], "last_sign_in": r["last"], "created": r["created"]}
            for r in rows if not security.is_disabled(r) and not r["break_glass"] and (r["last"] or r["created"]) < cutoff]


def switch_off_dormant(conn, days: int, who: str = "system", ip: str = "-") -> int:
    n = 0
    for d in dormant(conn, days):
        t = db.one(conn, "SELECT * FROM users WHERE id=?", (d["id"],))
        if t["role"] == "admin" and _active_admins(conn) <= 1:
            continue  # never switch off the last administrator
        conn.execute("UPDATE users SET disabled=1, disabled_until=0, disabled_reason=? WHERE id=?", (f"No sign-in for {days} days", d["id"]))
        conn.execute("DELETE FROM sessions WHERE user_id=?", (d["id"],))
        audit.log("admin.account_dormant_off", "medium", f"user:{d['id']} no sign-in for {days} days", who, ip, conn=conn)
        lifecycle.record(conn, "user", d["id"], who, "updated", {"account": "switched off", "reason": f"No sign-in for {days} days"})
        n += 1
    conn.commit()
    return n


@router.get("/users/dormant")
def dormant_list(days: Optional[int] = None, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    auto = int(_setting(conn, "dormant_days", "0") or 0)
    d = days if days else (auto or 90)
    return {"days": d, "auto_days": auto, "users": dormant(conn, max(7, min(730, d)))}


class DormantIn(BaseModel):
    days: int = Field(ge=0, le=730)


@router.put("/users/dormant")
def dormant_set(body: DormantIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    if 0 < body.days < 14:
        raise HTTPException(422, "Use 14 days or more, or 0 to turn it off.")
    _put_setting(conn, "dormant_days", str(body.days))
    audit.log("admin.dormant_policy", "medium", f"{body.days or 'off'}", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


@router.post("/users/dormant/run")
def dormant_run(request: Request, days: int = 90, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    return {"switched_off": switch_off_dormant(conn, max(14, min(730, days)), actor(user), ip_of(request))}


# ======================================================================= leaver checklist
OWNED = (("tasks", "Tasks"), ("vendors", "Vendors"), ("policies", "Policies"), ("assets", "Assets"), ("ropa", "Processing records"),
         ("treatments", "Risk treatments"), ("exceptions", "Exceptions"), ("continuity", "Continuity plans"))


def _names(t: dict) -> list:
    return [n for n in {t["username"].lower(), (t.get("full_name") or "").strip().lower()} if n]


def _owned(conn, t: dict) -> list:
    names, out = _names(t), []
    for table, label in OWNED:
        try:
            n = conn.execute(f"SELECT COUNT(*) FROM {table} WHERE lower(owner) IN ({','.join('?' * len(names))})", names).fetchone()[0]  # noqa: S608 - fixed table names
        except Exception:
            continue
        if n:
            out.append({"table": table, "label": label, "count": n})
    return out


@router.get("/users/{user_id}/offboard-preview")
def offboard_preview(user_id: int, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    t = _target(conn, user_id)
    c = lambda sql: conn.execute(sql, (user_id,)).fetchone()[0]  # noqa: E731
    return {"sessions": c("SELECT COUNT(*) FROM sessions WHERE user_id=?"), "tokens": c("SELECT COUNT(*) FROM api_tokens WHERE user_id=?"), "passkeys": c("SELECT COUNT(*) FROM passkeys WHERE user_id=?"),
            "trusted_devices": c("SELECT COUNT(*) FROM trusted_devices WHERE user_id=?"), "owned": _owned(conn, t), "is_admin": t["role"] == "admin",
            "last_admin": t["role"] == "admin" and _active_admins(conn) <= 1 and not security.is_disabled(t), "note": "Items are matched to the person by their user name or full name in the Owner field."}


class OffboardIn(BaseModel):
    reason: str = Field(min_length=3, max_length=200)
    hand_over_to: Optional[int] = None  # a user id: the work they owned goes to this person


@router.post("/users/{user_id}/offboard")
def offboard(user_id: int, body: OffboardIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    """The whole leaver checklist in one step, so nothing is forgotten: switch the account off, end every session, delete API tokens, passkeys and remembered devices, and hand owned work to someone."""
    t = _target(conn, user_id)
    heir = _target(conn, body.hand_over_to) if body.hand_over_to else None
    if heir and (heir["id"] == user_id or security.is_disabled(heir)):
        raise HTTPException(422, "Choose someone else, whose account is switched on, to take over the work.")
    owned = _owned(conn, t)
    disable_user(user_id, DisableIn(reason=f"Left: {body.reason.strip()}"[:200]), request, user, conn)  # also ends sessions and refuses the last administrator
    c = lambda sql: conn.execute(sql, (user_id,)).rowcount  # noqa: E731
    gone = {"tokens": c("DELETE FROM api_tokens WHERE user_id=?"), "passkeys": c("DELETE FROM passkeys WHERE user_id=?"), "trusted_devices": c("DELETE FROM trusted_devices WHERE user_id=?")}
    moved = 0
    if heir and owned:
        new = (heir.get("full_name") or heir["username"]).strip()
        names = _names(t)
        for o in owned:
            moved += conn.execute(f"UPDATE {o['table']} SET owner=? WHERE lower(owner) IN ({','.join('?' * len(names))})", (new, *names)).rowcount  # noqa: S608 - fixed table names
    conn.commit()
    audit.log("admin.offboarded", "high", f"user:{user_id} tokens={gone['tokens']} passkeys={gone['passkeys']} devices={gone['trusted_devices']} handed_over={moved}", actor(user), ip_of(request), conn=conn)
    lifecycle.record(conn, "user", user_id, actor(user), "updated", {"offboarded": body.reason.strip(), "handed_over": moved})
    return {"ok": True, **gone, "handed_over": moved, "unassigned": 0 if heir else sum(o["count"] for o in owned)}


# ======================================================================= time-limited roles and the emergency account
class TempRoleIn(BaseModel):
    role: Literal["analyst", "admin"]
    hours: int = Field(ge=1, le=72)
    reason: str = Field(default="", max_length=200)


@router.post("/users/{user_id}/temp-role")
def temp_role(user_id: int, body: TempRoleIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    """Raise someone's role for a few hours only: it goes back by itself, so nobody keeps elevated rights they no longer need."""
    t = _target(conn, user_id)
    if user_id == user["id"]:
        raise HTTPException(409, "You cannot raise your own role.")
    active = t["role_until"] > time.time()
    base = t["base_role"] if active and t["base_role"] else t["role"]
    if RANK[body.role] <= RANK[t["role"]]:
        raise HTTPException(409, f"They already have {t['role']} rights or more.")
    until = time.time() + body.hours * 3600
    conn.execute("UPDATE users SET role=?, base_role=?, role_until=? WHERE id=?", (body.role, base, until, user_id))
    conn.commit()
    audit.log("admin.temp_role_granted", "high", f"user:{user_id} {base} -> {body.role} for {body.hours} h {body.reason.strip()[:80]}", actor(user), ip_of(request), conn=conn)
    lifecycle.record(conn, "user", user_id, actor(user), "updated", {"role": [base, f"{body.role} for {body.hours} h"]})
    return {"ok": True, "until": until}


@router.delete("/users/{user_id}/temp-role")
def temp_role_end(user_id: int, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    t = _target(conn, user_id)
    if t["role_until"] <= 0:
        raise HTTPException(409, "They have no time-limited role.")
    conn.execute("UPDATE users SET role=?, base_role='', role_until=0 WHERE id=?", (t["base_role"] or "viewer", user_id))
    conn.commit()
    audit.log("admin.temp_role_ended", "medium", f"user:{user_id} ended early", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


class BreakGlassIn(BaseModel):
    on: bool


@router.post("/users/{user_id}/break-glass")
def break_glass(user_id: int, body: BreakGlassIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    """Mark an administrator account as the emergency account (for when single sign-on or the others are unavailable). Every sign-in to it raises a critical alert."""
    t = _target(conn, user_id)
    if body.on:
        if t["role"] != "admin":
            raise HTTPException(409, "An emergency account must be an administrator.")
        if conn.execute("SELECT COUNT(*) FROM users WHERE break_glass=1 AND deleted IS NULL AND id != ?", (user_id,)).fetchone()[0] >= 2:
            raise HTTPException(409, "At most two emergency accounts: more of them is more risk.")
    conn.execute("UPDATE users SET break_glass=? WHERE id=?", (int(body.on), user_id))
    conn.commit()
    audit.log("admin.break_glass_set", "high", f"user:{user_id} {'on' if body.on else 'off'}", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


# ======================================================================= access reviews
class ReviewIn(BaseModel):
    days: int = Field(default=14, ge=1, le=90)
    note: str = Field(default="", max_length=200)


def _review(conn, rid: int) -> dict:
    r = db.one(conn, "SELECT * FROM access_reviews WHERE id=?", (rid,))
    if not r:
        raise HTTPException(404, "No such review.")
    return r


@router.post("/access-reviews")
def review_start(body: ReviewIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    """Start a review: a list of everyone who has access, and for each a decision from someone other than themselves (keep, lower, or remove)."""
    if db.one(conn, "SELECT 1 FROM access_reviews WHERE closed IS NULL"):
        raise HTTPException(409, "A review is already open. Finish or close it first.")
    now = time.time()
    cur = conn.execute("INSERT INTO access_reviews (started, by, due, note) VALUES (?,?,?,?)", (now, actor(user), now + body.days * 86400, body.note.strip()))
    rid = cur.lastrowid
    rows = db.rows(conn, "SELECT u.id, u.username, u.role, u.disabled, u.disabled_until, u.expires, (SELECT MAX(ts) FROM login_history h WHERE h.user_id=u.id AND h.outcome IN ('success','trusted')) AS last "
                         "FROM users u WHERE u.deleted IS NULL ORDER BY u.id")
    for u in rows:
        if not security.is_disabled(u):
            conn.execute("INSERT INTO access_review_items (review_id, user_id, username, role, last_sign_in) VALUES (?,?,?,?,?)", (rid, u["id"], u["username"], u["role"], u["last"]))
    conn.commit()
    audit.log("admin.access_review_started", "medium", f"review {rid}", actor(user), ip_of(request), conn=conn)
    return {"id": rid}


@router.get("/access-reviews")
def review_list(user=Depends(require("admin")), conn=Depends(db.get_conn)):
    rows = db.rows(conn, "SELECT r.*, (SELECT COUNT(*) FROM access_review_items i WHERE i.review_id=r.id) AS total, (SELECT COUNT(*) FROM access_review_items i WHERE i.review_id=r.id AND i.decision != '') AS decided "
                         "FROM access_reviews r ORDER BY r.id DESC LIMIT 20")
    return {"reviews": rows, "now": time.time()}


@router.get("/access-reviews/{rid}")
def review_get(rid: int, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    r = _review(conn, rid)
    items = db.rows(conn, "SELECT i.*, u.role AS current_role FROM access_review_items i LEFT JOIN users u ON u.id=i.user_id AND u.deleted IS NULL WHERE i.review_id=? ORDER BY i.id", (rid,))
    return {"review": r, "items": items, "you": user["id"]}


class DecideIn(BaseModel):
    decision: Literal["keep", "viewer", "analyst", "remove"]
    note: str = Field(default="", max_length=200)


@router.post("/access-reviews/{rid}/items/{iid}/decide")
def review_decide(rid: int, iid: int, body: DecideIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    r = _review(conn, rid)
    if r["closed"]:
        raise HTTPException(409, "This review is closed.")
    it = db.one(conn, "SELECT * FROM access_review_items WHERE id=? AND review_id=?", (iid, rid))
    if not it:
        raise HTTPException(404, "No such line.")
    if it["decision"]:
        raise HTTPException(409, "This line was already decided.")
    if it["user_id"] == user["id"]:
        raise HTTPException(409, "You cannot review your own access: another administrator must.")
    if db.one(conn, "SELECT 1 FROM users WHERE id=? AND deleted IS NULL", (it["user_id"],)):
        if body.decision == "remove":
            disable_user(it["user_id"], DisableIn(reason=f"Removed in access review {rid}"), request, user, conn)
        elif body.decision in ("viewer", "analyst"):
            cur = db.one(conn, "SELECT role FROM users WHERE id=?", (it["user_id"],))["role"]
            if cur != body.decision:
                patch_user(it["user_id"], UserPatch(role=body.decision), request, user, conn)
    conn.execute("UPDATE access_review_items SET decision=?, decided_by=?, decided_at=?, note=? WHERE id=?", (body.decision, actor(user), time.time(), body.note.strip(), iid))
    conn.commit()
    audit.log("admin.access_review_decision", "medium", f"review {rid} user:{it['user_id']} {body.decision}", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


@router.post("/access-reviews/{rid}/close")
def review_close(rid: int, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    r = _review(conn, rid)
    if r["closed"]:
        raise HTTPException(409, "Already closed.")
    left = conn.execute("SELECT COUNT(*) FROM access_review_items WHERE review_id=? AND decision=''", (rid,)).fetchone()[0]
    conn.execute("UPDATE access_reviews SET closed=? WHERE id=?", (time.time(), rid))
    conn.commit()
    audit.log("admin.access_review_closed", "medium", f"review {rid}, {left} not reviewed", actor(user), ip_of(request), conn=conn)
    return {"ok": True, "not_reviewed": left}


@router.get("/access-reviews/{rid}/export.csv")
def review_export(rid: int, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    """The evidence an auditor asks for: who had what, who decided, and when."""
    r = _review(conn, rid)
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["review", "user", "role at start", "last sign-in", "decision", "decided by", "decided at", "note"])
    ts = lambda v: time.strftime("%Y-%m-%d %H:%M", time.gmtime(v)) if v else ""  # noqa: E731
    for i in db.rows(conn, "SELECT * FROM access_review_items WHERE review_id=? ORDER BY id", (rid,)):
        w.writerow([rid, _csv_safe(i["username"]), i["role"], ts(i["last_sign_in"]), i["decision"] or "not reviewed", i["decided_by"], ts(i["decided_at"]), _csv_safe(i["note"])])
    audit.log("admin.access_review_exported", "low", f"review {r['id']}", actor(user), ip_of(request), conn=conn)
    return Response(out.getvalue(), media_type="text/csv", headers={"Content-Disposition": f"attachment; filename=access-review-{rid}.csv"})


# ======================================================================= privacy requests
KINDS = Literal["access", "correction", "erasure", "withdraw_consent", "nominee", "complaint", "other"]
me_router = APIRouter(prefix="/api/auth", tags=["privacy"])


class PrivacyIn(BaseModel):
    kind: KINDS
    detail: str = Field(default="", max_length=1000)


@me_router.get("/privacy-requests")
def my_requests(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    return db.rows(conn, "SELECT id, kind, detail, created, status, response, resolved_at FROM privacy_requests WHERE user_id=? ORDER BY id DESC LIMIT 50", (user["id"],))


@me_router.post("/privacy-requests")
def file_request(body: PrivacyIn, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    if body.kind in ("correction", "complaint", "other", "withdraw_consent") and len(body.detail.strip()) < 5:
        raise HTTPException(422, "Say a little about what you need.")
    if conn.execute("SELECT COUNT(*) FROM privacy_requests WHERE user_id=? AND status='open'", (user["id"],)).fetchone()[0] >= 10:
        raise HTTPException(409, "You already have ten open requests. Wait for a reply to one of them first.")
    cur = conn.execute("INSERT INTO privacy_requests (user_id, kind, detail, created) VALUES (?,?,?,?)", (user["id"], body.kind, body.detail.strip(), time.time()))
    conn.commit()
    audit.log("privacy.request_filed", "medium", f"request {cur.lastrowid}: {body.kind}", actor(user), ip_of(request), conn=conn)
    notify.send("Privacy request", f"{user['username']} filed a {body.kind.replace('_', ' ')} request. Answer it in Settings, Privacy.", 2)
    return {"id": cur.lastrowid}


class NomineeIn(BaseModel):
    name: str = Field(default="", max_length=80)
    relation: str = Field(default="", max_length=40)
    contact: str = Field(default="", max_length=120)


@me_router.get("/nominee")
def nominee_get(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    try:
        return json.loads(db.one(conn, "SELECT nominee FROM users WHERE id=?", (user["id"],))["nominee"] or "{}")
    except ValueError:
        return {}


@me_router.put("/nominee")
def nominee_set(body: NomineeIn, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    """The person who may exercise this person's data rights if they cannot (for example, in case of incapacity)."""
    clean = {k: re.sub(r"[\x00-\x1f\x7f]", "", v).strip() for k, v in body.model_dump().items()}
    if any(clean.values()) and not (clean["name"] and clean["contact"]):
        raise HTTPException(422, "A nominee needs a name and a way to reach them.")
    conn.execute("UPDATE users SET nominee=? WHERE id=?", (json.dumps(clean) if any(clean.values()) else "", user["id"]))
    conn.commit()
    audit.log("privacy.nominee_set", "low", "nominee updated" if any(clean.values()) else "nominee removed", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


class GrievanceIn(BaseModel):
    name: str = Field(default="", max_length=80)
    email: str = Field(default="", max_length=254)
    phone: str = Field(default="", max_length=30)
    hours: str = Field(default="", max_length=80)
    response_days: int = Field(default=30, ge=1, le=90)


@router.get("/privacy/info")
def privacy_info(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    try:
        info = json.loads(_setting(conn, "privacy_info", "{}"))
    except ValueError:
        info = {}
    return {"name": info.get("name", ""), "email": info.get("email", ""), "phone": info.get("phone", ""), "hours": info.get("hours", ""), "response_days": info.get("response_days", 30)}


@router.put("/privacy/info")
def privacy_info_set(body: GrievanceIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    if body.email and not EMAIL_RE.match(body.email):
        raise HTTPException(422, "That does not look like an e-mail address.")
    _put_setting(conn, "privacy_info", json.dumps(body.model_dump()))
    audit.log("privacy.contact_set", "low", "grievance contact updated", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


@router.get("/privacy/requests")
def all_requests(status: str = "", user=Depends(require("admin")), conn=Depends(db.get_conn)):
    sql = "SELECT r.*, u.username FROM privacy_requests r LEFT JOIN users u ON u.id=r.user_id"
    rows = db.rows(conn, sql + (" WHERE r.status=?" if status else "") + " ORDER BY r.status='open' DESC, r.id DESC LIMIT 200", (status,) if status else ())
    return {"requests": rows, "now": time.time()}


class ResolveIn(BaseModel):
    status: Literal["done", "declined"]
    response: str = Field(min_length=3, max_length=1000)


@router.post("/privacy/requests/{rid}/resolve")
def resolve_request(rid: int, body: ResolveIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    row = db.one(conn, "SELECT * FROM privacy_requests WHERE id=?", (rid,))
    if not row:
        raise HTTPException(404, "No such request.")
    if row["status"] != "open":
        raise HTTPException(409, "Already answered.")
    conn.execute("UPDATE privacy_requests SET status=?, response=?, resolved_by=?, resolved_at=? WHERE id=?", (body.status, body.response.strip(), actor(user), time.time(), rid))
    conn.commit()
    audit.log("privacy.request_resolved", "medium", f"request {rid}: {body.status}", actor(user), ip_of(request), conn=conn)
    return {"ok": True}
