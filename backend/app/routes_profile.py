"""Profile and account management for the signed-in person: who they are, where they are signed in, a copy of their data, and leaving.

 - Profile: display name, job title, team, phone, time zone, avatar colour, and whether to be told about new sign-ins.
 - Sessions: every place the account is signed in, with the last network and device, and a way to sign any of them out.
 - Your data: a download of what Aegis holds about the account (the right of access in DPDP and the GDPR), and deletion on request (the right to erasure).
   Deletion is deliberately honest about what it cannot do: the audit trail is hash-chained, so entries cannot be removed without breaking the evidence of everyone else's actions.
"""
import base64
import json
import re
import time

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field

from . import audit, config, db, lifecycle, mfa, security
from .routes_data import _reauth
from .security import actor, ip_of, require

router = APIRouter(prefix="/api/auth", tags=["profile"])
people_router = APIRouter(prefix="/api/people", tags=["people"])
TZ_RE = re.compile(r"^(UTC|[A-Za-z_]+(/[A-Za-z0-9_+-]+){1,2})?$")
PHONE_RE = re.compile(r"^[0-9 +()\-]{0,24}$")
ID_RE = re.compile(r"^[A-Za-z0-9._/-]{0,32}$")
COLORS = ("indigo", "teal", "green", "amber", "orange", "red", "pink", "slate")
# what a person is responsible for in the security programme: shown on their card so colleagues know whom to ask
RESPONSIBILITIES = {"incident_handler": "Incident handler", "on_call": "On call for security alerts", "dpo": "Data protection officer", "certin_poc": "CERT-In point of contact",
                    "control_owner": "Control owner", "risk_owner": "Risk owner", "approver": "Approves risk acceptance", "auditor": "Internal auditor"}
LANDING = {"": "Overview", "/inbox": "Inbox", "/siem": "SIEM", "/incidents": "Incidents", "/framework/risks": "Risk register", "/network": "Network map", "/people": "People"}
AVAILABILITY = {"available": "Available", "busy": "Busy, focusing", "away": "Away", "ooo": "Out of office"}
MAX_PHOTO = 150_000


def _state(u: dict) -> str:
    """Out of office ends by itself on the date given."""
    if u.get("availability") == "ooo" and u.get("ooo_until") and u["ooo_until"] < time.time():
        return "available"
    return u.get("availability") or "available"


def _profile(u: dict, conn=None) -> dict:
    delegate = db.one(conn, "SELECT id, username, full_name FROM users WHERE id=? AND deleted IS NULL", (u["delegate_id"],)) if conn is not None and u.get("delegate_id") else None
    return {"username": u["username"], "role": u["role"], "full_name": u.get("full_name", ""), "pronouns": u.get("pronouns", ""), "bio": u.get("bio", ""), "job_title": u.get("job_title", ""),
            "department": u.get("department", ""), "location": u.get("location", ""), "employee_id": u.get("employee_id", ""), "phone": u.get("phone", ""), "timezone": u.get("timezone", ""),
            "avatar_color": u.get("avatar_color", "") or "indigo", "notice_signin": bool(u.get("notice_signin", 1)), "email": u.get("email", ""), "email_verified": bool(u.get("email_verified")),
            "created": u["created"], "time_format": u.get("time_format", ""), "date_format": u.get("date_format", ""), "landing_page": u.get("landing_page", ""),
            "availability": u.get("availability") or "available", "ooo_until": u.get("ooo_until"), "delegate_id": u.get("delegate_id"),
            "delegate": (delegate["full_name"] or delegate["username"]) if delegate else "", "responsibilities": json.loads(u.get("responsibilities") or "[]"), "unit_id": u.get("unit_id"), "manager_id": u.get("manager_id"),
            "show_phone": bool(u.get("show_phone")), "show_email": bool(u.get("show_email", 1)), "directory_visible": bool(u.get("directory_visible", 1)),
            "photo_v": (lambda r: r["updated"] if r else None)(conn.execute("SELECT updated FROM user_avatars WHERE user_id=?", (u["id"],)).fetchone()) if conn is not None else None}


def prefs_of(u: dict) -> dict:
    """The few settings the whole interface follows: how times and dates are written, and where to land after signing in."""
    return {"timezone": u.get("timezone", ""), "time_format": u.get("time_format", ""), "date_format": u.get("date_format", ""), "landing_page": u.get("landing_page", "")}


def health(conn, u: dict) -> dict:
    """A short checklist of what would make this account harder to take over, and what makes the profile useful to colleagues. Every item says what to do."""
    pol = mfa.policy(conn)
    methods = mfa.usable(pol, mfa.enrolled(conn, u))
    codes = conn.execute("SELECT COUNT(*) FROM backup_codes WHERE user_id=? AND used=0", (u["id"],)).fetchone()[0]
    items = [
        {"id": "email", "label": "Confirmed e-mail address", "ok": bool(u.get("email") and u.get("email_verified")), "hint": "Sign-in codes and security notices need it.", "tab": "methods"},
        {"id": "second", "label": "A strong second step", "ok": mfa.strength(conn, u, pol) >= 2, "hint": "An authenticator app, phone approval or a passkey.", "tab": "methods"},
        {"id": "passkey", "label": "A passkey added", "ok": "passkey" in methods, "hint": "Passkeys cannot be phished.", "tab": "methods"},
        {"id": "recovery", "label": "Recovery codes in hand", "ok": (not u["mfa_enabled"]) or codes >= 3, "hint": f"{codes} left. Make a new set before you run out." if u["mfa_enabled"] else "Set up an authenticator app first.", "tab": "methods"},
        {"id": "profile", "label": "Profile filled in", "ok": bool(u.get("full_name") and u.get("job_title") and u.get("department")), "hint": "A name, title and team help colleagues know whom to ask.", "tab": "profile"},
        {"id": "cover", "label": "Cover arranged when away", "ok": _state(u) != "ooo" or bool(u.get("delegate_id")), "hint": "Choose who covers your work while you are out of office.", "tab": "profile"},
    ]
    done = sum(1 for i in items if i["ok"])
    return {"items": items, "score": round(100 * done / len(items))}


@router.get("/profile")
def get_profile(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    u = db.one(conn, "SELECT * FROM users WHERE id=?", (user["id"],))
    last = conn.execute("SELECT ts FROM login_history WHERE user_id=? AND outcome IN ('success','trusted') ORDER BY ts DESC LIMIT 1 OFFSET 1", (user["id"],)).fetchone()
    return {**_profile(u, conn), "previous_sign_in": last["ts"] if last else None, "health": health(conn, u),
            "options": {"colors": COLORS, "responsibilities": RESPONSIBILITIES, "landing": LANDING, "availability": AVAILABILITY}}


class ProfileIn(BaseModel):
    full_name: str = Field(default="", max_length=80)
    pronouns: str = Field(default="", max_length=30)
    bio: str = Field(default="", max_length=300)
    job_title: str = Field(default="", max_length=80)
    department: str = Field(default="", max_length=80)
    location: str = Field(default="", max_length=80)
    employee_id: str = Field(default="", max_length=32)
    phone: str = Field(default="", max_length=24)
    timezone: str = Field(default="", max_length=64)
    avatar_color: str = Field(default="indigo", max_length=12)
    notice_signin: bool = True
    time_format: str = Field(default="", max_length=2)
    date_format: str = Field(default="", max_length=3)
    landing_page: str = Field(default="", max_length=40)
    availability: str = Field(default="available", max_length=12)
    ooo_until: float | None = None
    delegate_id: int | None = None
    responsibilities: list[str] = Field(default_factory=list, max_length=12)
    show_phone: bool = False
    show_email: bool = True
    directory_visible: bool = True
    unit_id: int | None = None
    manager_id: int | None = None


@router.put("/profile")
def put_profile(body: ProfileIn, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    if not PHONE_RE.match(body.phone):
        raise HTTPException(422, "A phone number can contain digits, spaces, + ( ) and -.")
    if not TZ_RE.match(body.timezone):
        raise HTTPException(422, "A time zone looks like Asia/Kolkata or UTC.")
    if body.avatar_color not in COLORS:
        raise HTTPException(422, "Choose one of the offered colours.")
    if not ID_RE.match(body.employee_id):
        raise HTTPException(422, "An ID can contain letters, digits and . _ / - only.")
    if body.time_format not in ("", "12", "24") or body.date_format not in ("", "dmy", "mdy", "ymd"):
        raise HTTPException(422, "Unknown time or date format.")
    if body.landing_page not in LANDING:
        raise HTTPException(422, "Choose one of the offered start pages.")
    if body.availability not in AVAILABILITY:
        raise HTTPException(422, "Unknown availability.")
    if any(r not in RESPONSIBILITIES for r in body.responsibilities):
        raise HTTPException(422, "Unknown responsibility.")
    if body.availability == "ooo" and body.ooo_until and body.ooo_until < time.time():
        raise HTTPException(422, "The return date has already passed.")
    if body.delegate_id is not None:
        delegate = db.one(conn, "SELECT id FROM users WHERE id=? AND deleted IS NULL", (body.delegate_id,))
        if not delegate or body.delegate_id == user["id"]:
            raise HTTPException(422, "Choose a colleague, not yourself, to cover for you.")
    from .routes_org import place_person  # the reporting-loop check lives with the structure

    place_person(conn, user["id"], body.unit_id, body.manager_id)
    clean = lambda t: re.sub(r"[\x00-\x1f\x7f]", "", t).strip()
    conn.execute("""UPDATE users SET full_name=?, pronouns=?, bio=?, job_title=?, department=?, location=?, employee_id=?, phone=?, timezone=?, avatar_color=?, notice_signin=?,
                    time_format=?, date_format=?, landing_page=?, availability=?, ooo_until=?, delegate_id=?, responsibilities=?, show_phone=?, show_email=?, directory_visible=? WHERE id=?""",
                 (clean(body.full_name), clean(body.pronouns), clean(body.bio), clean(body.job_title), clean(body.department), clean(body.location), body.employee_id, body.phone.strip(), body.timezone,
                  body.avatar_color, int(body.notice_signin), body.time_format, body.date_format, body.landing_page, body.availability, body.ooo_until if body.availability == "ooo" else None,
                  body.delegate_id, json.dumps(sorted(set(body.responsibilities))), int(body.show_phone), int(body.show_email), int(body.directory_visible), user["id"]))
    conn.commit()
    audit.log("auth.profile_updated", "info", "profile details changed", actor(user), ip_of(request), conn=conn)
    return _profile(db.one(conn, "SELECT * FROM users WHERE id=?", (user["id"],)), conn)


# ---------------------------------------------------------------------------------------------- photo
class PhotoIn(BaseModel):
    data: str = Field(max_length=250_000)  # base64 of the image, already shrunk by the browser


def _image_kind(raw: bytes) -> str | None:
    if raw[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if raw[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    if raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return "image/webp"
    return None


@router.put("/avatar")
def put_avatar(body: PhotoIn, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    try:
        raw = base64.b64decode(body.data, validate=True)
    except Exception:
        raise HTTPException(422, "That is not an image.")
    mime = _image_kind(raw)  # the type is decided by the bytes, never by what the browser claims
    if not mime:
        raise HTTPException(422, "Use a JPEG, PNG or WebP picture.")
    if len(raw) > MAX_PHOTO:
        raise HTTPException(413, "The picture is too large after shrinking. Try a simpler one.")
    conn.execute("INSERT OR REPLACE INTO user_avatars (user_id, mime, data, updated) VALUES (?,?,?,?)", (user["id"], mime, base64.b64encode(raw).decode(), time.time()))
    conn.commit()
    audit.log("auth.photo_changed", "info", "profile picture changed", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


@router.delete("/avatar")
def del_avatar(request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    conn.execute("DELETE FROM user_avatars WHERE user_id=?", (user["id"],))
    conn.commit()
    audit.log("auth.photo_removed", "info", "profile picture removed", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


@people_router.get("/{uid}/avatar")
def avatar(uid: int, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    row = conn.execute("""SELECT a.mime, a.data FROM user_avatars a JOIN users u ON u.id=a.user_id
                          WHERE a.user_id=? AND u.deleted IS NULL AND (u.directory_visible=1 OR u.id=?)""", (uid, user["id"])).fetchone()
    if not row:
        raise HTTPException(404, "No picture.")
    return Response(base64.b64decode(row["data"]), media_type=row["mime"], headers={"x-content-type-options": "nosniff", "content-security-policy": "default-src 'none'", "cache-control": "private, max-age=300"})


# ---------------------------------------------------------------------------------------------- people
@people_router.get("")
def people(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    """The directory: who is who, what they are responsible for, whether they are around, and how to reach them. Only what each person chose to share."""
    rows = db.rows(conn, "SELECT * FROM users WHERE deleted IS NULL AND (directory_visible=1 OR id=?) ORDER BY COALESCE(NULLIF(full_name,''), username)", (user["id"],))
    everyone = {r["id"]: (r["full_name"] or r["username"]) for r in db.rows(conn, "SELECT id, username, full_name FROM users WHERE deleted IS NULL")}
    photos = {r["user_id"]: r["updated"] for r in db.rows(conn, "SELECT user_id, updated FROM user_avatars")}
    units = {r["id"]: r["name"] for r in db.rows(conn, "SELECT id, name FROM org_units")}
    out = []
    for r in rows:
        st = _state(r)
        out.append({"unit_id": r.get("unit_id"), "unit": units.get(r.get("unit_id"), ""), "manager_id": r.get("manager_id"), "manager": everyone.get(r.get("manager_id"), ""), "id": r["id"], "username": r["username"] if (user["role"] in ("admin", "analyst") or r["id"] == user["id"] or not r["full_name"]) else "", "name": r["full_name"] or r["username"], "pronouns": r["pronouns"], "role": r["role"], "job_title": r["job_title"], "department": r["department"],
                    "location": r["location"], "bio": r["bio"], "timezone": r["timezone"], "avatar_color": r["avatar_color"] or "indigo", "photo": photos.get(r["id"]),
                    "responsibilities": json.loads(r["responsibilities"] or "[]"), "availability": st, "ooo_until": r["ooo_until"] if st == "ooo" else None,
                    "covered_by": everyone.get(r["delegate_id"], "") if st == "ooo" and r["delegate_id"] else "",
                    "phone": r["phone"] if r["show_phone"] or r["id"] == user["id"] else "", "email": r["email"] if r["email"] and r["email_verified"] and (r["show_email"] or r["id"] == user["id"]) else "",
                    "you": r["id"] == user["id"]})
    return {"people": out, "colleagues": [{"id": k, "name": v} for k, v in everyone.items() if k != user["id"]], "responsibilities": RESPONSIBILITIES, "availability": AVAILABILITY}


@people_router.get("/{uid}/profile")
def person_profile(uid: int, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    """Another person's full profile, for analysts and administrators: who they are, how to reach them, and how their account is protected and used.

    Contact details follow what the person chose to share, except that an administrator sees them anyway (and the page says so). Every view is written to
    the audit trail, so looking at someone's account is itself on record."""
    u = db.one(conn, "SELECT * FROM users WHERE id=? AND deleted IS NULL", (uid,))
    if not u:
        raise HTTPException(404, "No such person.")
    admin, me = user["role"] == "admin", uid == user["id"]
    shared_email = bool(u["email"] and u["email_verified"] and (u["show_email"] or me))
    shared_phone = bool(u["phone"] and (u["show_phone"] or me))
    units = {r["id"]: r["name"] for r in db.rows(conn, "SELECT id, name FROM org_units")}
    names = {r["id"]: (r["full_name"] or r["username"]) for r in db.rows(conn, "SELECT id, username, full_name FROM users WHERE deleted IS NULL")}
    st = _state(u)
    now = time.time()
    methods = mfa.enrolled(conn, u)
    last = conn.execute("SELECT ts, outcome, method FROM login_history WHERE user_id=? AND outcome IN ('success','trusted') ORDER BY ts DESC LIMIT 1", (uid,)).fetchone()
    sessions_open = conn.execute("SELECT COUNT(*) FROM sessions WHERE user_id=? AND pending_mfa=0", (uid,)).fetchone()[0]
    sign_ins = db.rows(conn, "SELECT ts, outcome, method, device, ip, net, risk FROM login_history WHERE user_id=? ORDER BY ts DESC LIMIT 8", (uid,))
    events = db.rows(conn, "SELECT ts, event, severity, detail FROM audit WHERE actor=? ORDER BY id DESC LIMIT 10", (actor(u),))
    photo = conn.execute("SELECT updated FROM user_avatars WHERE user_id=?", (uid,)).fetchone()
    audit.log("people.profile_viewed", "info", f"user:{uid}", actor(user), ip_of(request), conn=conn)
    return {
        "id": uid, "username": u["username"], "name": u["full_name"] or u["username"], "pronouns": u["pronouns"], "role": u["role"], "bio": u["bio"], "job_title": u["job_title"], "department": u["department"],
        "location": u["location"], "employee_id": u["employee_id"] if admin or me else "", "timezone": u["timezone"], "avatar_color": u["avatar_color"] or "indigo", "photo": photo["updated"] if photo else None,
        "unit": units.get(u.get("unit_id"), ""), "manager": names.get(u.get("manager_id"), ""), "responsibilities": json.loads(u["responsibilities"] or "[]"), "availability": st,
        "ooo_until": u["ooo_until"] if st == "ooo" else None, "covered_by": names.get(u["delegate_id"], "") if st == "ooo" and u["delegate_id"] else "",
        "email": u["email"] if u["email"] and (admin or shared_email) else "", "email_verified": bool(u["email_verified"]), "email_hidden": bool(u["email"]) and not shared_email,
        "phone": u["phone"] if u["phone"] and (admin or shared_phone) else "", "phone_hidden": bool(u["phone"]) and not shared_phone,
        "you": me, "in_directory": bool(u["directory_visible"]), "created": u["created"],
        "security": {"methods": methods, "second_step": bool(set(methods) - {"sso"}), "sso": bool(u["sso"]), "locked": u["locked_until"] > now, "temp_role": {"until": u["role_until"], "base": u["base_role"]} if u["role_until"] > now else None, "break_glass": bool(u["break_glass"]), "break_glass_tested": u["break_glass_tested"] or None, "invite_pending": bool(conn.execute("SELECT 1 FROM invites WHERE user_id=? AND used IS NULL AND expires > ?", (uid, now)).fetchone()), "disabled": security.is_disabled(u), "disabled_until": u["disabled_until"] or None, "disabled_reason": u["disabled_reason"], "expires": u["expires"] or None, "failed_attempts": u["failed"], "must_change_password": bool(u["must_change"]),
                     "last_sign_in": last["ts"] if last else None, "last_method": last["method"] if last else "", "open_sessions": sessions_open},
        "sign_ins": sign_ins, "activity": events,
        "responsibility_names": RESPONSIBILITIES, "availability_names": AVAILABILITY,
    }


@router.get("/activity")
def activity(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    """What this account did recently, straight from the audit trail, so an action you do not remember stands out."""
    return {"events": db.rows(conn, "SELECT ts, event, severity, detail, ip FROM audit WHERE actor=? ORDER BY id DESC LIMIT 25", (actor(user),))}


# ---------------------------------------------------------------------------------------------- sessions
@router.get("/sessions")
def sessions(request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    sid = request.cookies.get(security.COOKIE)
    mine = security._hash(sid) if sid else ""
    rows = db.rows(conn, "SELECT sid_hash, created, last_seen, pending_mfa, ip, ua FROM sessions WHERE user_id=? ORDER BY last_seen DESC", (user["id"],))
    return {"sessions": [{"id": r["sid_hash"][:16], "created": r["created"], "last_seen": r["last_seen"], "ip": r["ip"], "device": mfa.device_name(r["ua"]) if r["ua"] else "Unknown device",
                          "current": r["sid_hash"] == mine, "waiting_for_second_step": bool(r["pending_mfa"])} for r in rows],
            "limits": {"idle_minutes": config.SESSION_IDLE // 60, "max_hours": round(config.SESSION_ABSOLUTE / 3600, 1)}}


@router.delete("/sessions/{sid}")
def end_session(sid: str, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    if not re.fullmatch(r"[0-9a-f]{16}", sid):
        raise HTTPException(404, "No such session.")
    cookie = request.cookies.get(security.COOKIE)
    if cookie and security._hash(cookie).startswith(sid):
        raise HTTPException(409, "That is the session you are using. Sign out from the menu instead.")
    n = conn.execute("DELETE FROM sessions WHERE user_id=? AND substr(sid_hash, 1, 16)=?", (user["id"], sid)).rowcount
    conn.commit()
    if not n:
        raise HTTPException(404, "No such session.")
    audit.log("auth.session_ended", "info", "a session was signed out from the session list", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


@router.post("/sessions/end-others")
def end_others(request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    cookie = request.cookies.get(security.COOKIE)
    n = conn.execute("DELETE FROM sessions WHERE user_id=? AND sid_hash != ?", (user["id"], security._hash(cookie) if cookie else "")).rowcount
    conn.commit()
    audit.log("auth.sessions_ended", "medium", f"{n} other session(s) signed out", actor(user), ip_of(request), conn=conn)
    return {"ended": n}


# ---------------------------------------------------------------------------------------------- your data
@router.get("/export")
def export(request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    """Everything Aegis holds about this account, as one file. Secrets (the password hash, authenticator seed, token values, recovery codes) are not included: they are not data about you, they are keys to you."""
    u = db.one(conn, "SELECT * FROM users WHERE id=?", (user["id"],))
    uid = user["id"]
    now = time.time()
    data = {
        "exported_at": now, "about": "A copy of the personal data Aegis holds about this account. Secrets are left out on purpose.",
        "profile": _profile(u, conn),
        "sign_in": {"authenticator_app": bool(u["mfa_enabled"]), "email_codes": bool(u.get("email_mfa")), "phone_approval": bool(u.get("push_enabled")), "single_sign_on": bool(u.get("sso")),
                    "passkeys": db.rows(conn, "SELECT name, created, last_used FROM passkeys WHERE user_id=?", (uid,)),
                    "unused_recovery_codes": conn.execute("SELECT COUNT(*) FROM backup_codes WHERE user_id=? AND used=0", (uid,)).fetchone()[0]},
        "trusted_devices": db.rows(conn, "SELECT label, ip, created, last_used, expires FROM trusted_devices WHERE user_id=?", (uid,)),
        "sessions": db.rows(conn, "SELECT created, last_seen, ip FROM sessions WHERE user_id=?", (uid,)),
        "sign_in_history": mfa.history(conn, uid, 200),
        "api_tokens": db.rows(conn, "SELECT name, prefix, role, created, expires, last_used FROM api_tokens WHERE user_id=?", (uid,)),
        "privacy_requests": db.rows(conn, "SELECT kind, detail, created, status, response FROM privacy_requests WHERE user_id=?", (uid,)),
        "nominee": u.get("nominee") or "",
        "audit_trail": db.rows(conn, "SELECT ts, event, severity, detail, ip FROM audit WHERE actor=? ORDER BY id DESC LIMIT 2000", (actor(user),)),
    }
    audit.log("auth.data_exported", "info", "downloaded a copy of their own data", actor(user), ip_of(request), conn=conn)
    return Response(json.dumps(data, indent=2, default=str), media_type="application/json", headers={"content-disposition": f'attachment; filename="aegis-my-data-{time.strftime("%Y-%m-%d")}.json"'})


class DeleteIn(BaseModel):
    password: str = Field(default="", max_length=200)
    confirm: str = Field(default="", max_length=64)


@router.post("/delete-account")
def delete_account(body: DeleteIn, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    """Leave. The account is closed at once (it cannot sign in and every session ends) and held in the trash for 30 days, so a mistake or a coerced request can be undone by an administrator,
    then removed. The audit trail keeps the account's actions, because it is a tamper-evident chain that others rely on."""
    _reauth(conn, user, body.password)
    if body.confirm.strip().lower() != user["username"].lower():
        raise HTTPException(422, "Type your username exactly to confirm.")
    if user["role"] == "admin" and conn.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND deleted IS NULL AND id != ?", (user["id"],)).fetchone()[0] < 1:
        raise HTTPException(409, "You are the only administrator. Make someone else an administrator first, so Aegis is never left without one.")
    lifecycle.soft_delete(conn, "user", user["id"], actor(user), "closed by the account holder")
    conn.execute("DELETE FROM sessions WHERE user_id=?", (user["id"],))
    conn.execute("DELETE FROM trusted_devices WHERE user_id=?", (user["id"],))
    conn.commit()
    audit.log("auth.account_closed", "high", f"{user['username']} closed their own account", actor(user), ip_of(request), conn=conn)
    return {"ok": True, "restorable_days": 30}
