"""Sign-in methods and policy: e-mail codes, push approval, trusted devices, recovery, and the administrator's view of who is protected how."""
import re
import time

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from . import audit, config, crypto, db, mfa, notify, security, sms, smsfmt, tgbot
from .routes_data import _reauth
from .security import actor, ip_of, require

router = APIRouter(prefix="/api", tags=["mfa"])
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-']{1,64}@[A-Za-z0-9.\-]{1,190}\.[A-Za-z]{2,24}$")


def _guard(fn):
    try:
        return fn()
    except mfa.MfaError as e:
        raise HTTPException(e.status, str(e))


def _pending(conn, request):
    """The half-signed-in session of someone who has given the right password and still has to prove the second step."""
    sess = security.load_session(conn, request)
    if not sess or not sess["pending_mfa"]:
        raise HTTPException(401, "Sign in again.")
    user = db.one(conn, "SELECT * FROM users WHERE id=? AND deleted IS NULL", (sess["user_id"],))
    if not user:
        raise HTTPException(401, "Sign in again.")
    return sess, user


def _origin(request: Request) -> str:
    base = config.base_url(request)
    return f"{base}/settings" if base else ""


# --------------------------------------------------------------- during sign-in (half-signed-in session)
@router.post("/auth/mfa/email/send")
def email_send(request: Request, conn=Depends(db.get_conn)):
    sess, user = _pending(conn, request)
    ctx = {"ip": ip_of(request), "ua": request.headers.get("user-agent", ""), "url": _origin(request)}
    return _guard(lambda: mfa.send_code(conn, user, "email", sess["sid_hash"], ctx))


@router.post("/auth/mfa/sms/send")
def sms_send(request: Request, conn=Depends(db.get_conn)):
    sess, user = _pending(conn, request)
    ctx = {"ip": ip_of(request), "ua": request.headers.get("user-agent", "")}
    return _guard(lambda: mfa.send_sms_code(conn, user, "sms", sess["sid_hash"], ctx))


@router.post("/auth/mfa/push/start")
def push_start(request: Request, conn=Depends(db.get_conn)):
    sess, user = _pending(conn, request)
    return _guard(lambda: mfa.start_push(conn, user, sess["sid_hash"], ip_of(request), request.headers.get("user-agent", "")))


@router.get("/auth/mfa/push/status")
def push_status(request: Request, conn=Depends(db.get_conn)):
    sess, user = _pending(conn, request)
    return mfa.push_status(conn, user, sess["sid_hash"])


class RecoveryIn(BaseModel):
    reason: str = Field(default="", max_length=300)


@router.post("/auth/mfa/recovery/request")
def recovery_request(body: RecoveryIn, request: Request, conn=Depends(db.get_conn)):
    _, user = _pending(conn, request)
    return mfa.request_recovery(conn, user, ip_of(request), body.reason)


@router.get("/auth/mfa/recovery/status")
def recovery_status(request: Request, conn=Depends(db.get_conn)):
    _, user = _pending(conn, request)
    return mfa.recovery_status(conn, user["id"])


# --------------------------------------------------------------- the signed-in user's own methods
def _code_expiry(conn, uid: int) -> float:
    """When the newest phone code still waiting for an answer stops working (0 when none), so the page can count down."""
    row = conn.execute("SELECT expires FROM mfa_challenges WHERE user_id=? AND kind='verify_phone' AND status='pending' AND expires > ? ORDER BY created DESC LIMIT 1", (uid, time.time())).fetchone()
    return row["expires"] if row else 0


class LinkIn(BaseModel):
    password: str = Field(default="", max_length=200)


@router.post("/auth/telegram/link")
def telegram_link(body: LinkIn, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    """A one-time link that opens the bot and ties that chat to this account. The password is asked again, because a link is a way into the account."""
    _reauth(conn, user, body.password)
    return _guard(lambda: tgbot.make_link(conn, user))


@router.get("/auth/telegram/status")
def telegram_status(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    return tgbot.status(conn, user["id"])


@router.delete("/auth/telegram")
def telegram_unlink(request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    tgbot.unlink(conn, user["id"])
    audit.log("auth.telegram_unlinked", "medium", "Telegram disconnected", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


class AlertsIn(BaseModel):
    enabled: bool


@router.put("/auth/telegram/alerts")
def telegram_alerts(body: AlertsIn, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    conn.execute("UPDATE users SET tg_alerts=? WHERE id=?", (int(body.enabled), user["id"]))
    conn.commit()
    return {"ok": True}


@router.get("/auth/mfa/methods")
def my_methods(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    pol = mfa.policy(conn)
    fresh = db.one(conn, "SELECT * FROM users WHERE id=?", (user["id"],))
    now = time.time()
    devices = db.rows(conn, "SELECT id, label, ip, created, last_used, expires FROM trusted_devices WHERE user_id=? AND expires > ? ORDER BY last_used DESC", (user["id"], now))
    return {"enrolled": mfa.enrolled(conn, fresh), "usable": mfa.usable(pol, mfa.enrolled(conn, fresh)), "strength": mfa.STRENGTH_LABEL[mfa.strength(conn, fresh, pol)],
            "required": mfa.STRENGTH_LABEL[mfa.required(pol, fresh["role"])], "email": fresh["email"], "email_verified": bool(fresh["email_verified"]), "email_mfa": bool(fresh["email_mfa"]),
            "push_enabled": bool(fresh["push_enabled"]), "phone": sms.mask(fresh["mfa_phone"]) if fresh["mfa_phone"] else "", "phone_verified": bool(fresh["phone_verified"]), "phone_code_expires": _code_expiry(conn, user["id"]), "telegram": {**tgbot.status(conn, user["id"]), "alerts": bool(fresh["tg_alerts"])}, "sms_mfa": bool(fresh["sms_mfa"]), "sms_ready": sms.ready(sms.load(conn)), "sms_route": sms.load(conn)["provider"], "smtp_ready": mfa.smtp_ready(conn), "remember_days": pol["remember_days"], "methods": mfa.METHODS, "allowed": pol["allowed"],
            "trusted_devices": devices, "history": mfa.history(conn, user["id"])}


class EmailIn(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(default="", max_length=200)


@router.post("/auth/email")
def set_email(body: EmailIn, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    email = body.email.strip().lower()
    if not EMAIL_RE.match(email):
        raise HTTPException(422, "That does not look like an e-mail address.")
    _reauth(conn, user, body.password)
    conn.execute("UPDATE users SET email=?, email_verified=0, email_mfa=0 WHERE id=?", (email, user["id"]))
    conn.commit()
    fresh = db.one(conn, "SELECT * FROM users WHERE id=?", (user["id"],))
    audit.log("auth.email_changed", "medium", f"e-mail set to {mfa.mask(email)}, not yet confirmed", actor(user), ip_of(request), conn=conn)
    ctx = {"ip": ip_of(request), "ua": request.headers.get("user-agent", "")}
    return _guard(lambda: mfa.send_code(conn, fresh, "verify_email", "", ctx))


class PhoneIn(BaseModel):
    phone: str = Field(max_length=40)
    region: str = Field(default="", max_length=2)  # the country to assume when the number has no country code of its own
    password: str = Field(default="", max_length=200)


def _region(conn, asked: str) -> str:
    try:
        return sms.check_region(asked) if asked else sms.load(conn)["default_region"]
    except ValueError:
        raise HTTPException(422, "Unknown country.")


@router.post("/auth/phone/check")
def check_phone(body: PhoneIn, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    """What a typed number means, for the form to show as the person types: nothing is stored and nothing is sent."""
    return sms.describe(body.phone, _region(conn, body.region))


@router.get("/auth/phone/regions")
def phone_regions(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    import phonenumbers
    return {"default": sms.load(conn)["default_region"], "regions": [{"region": r, "code": phonenumbers.country_code_for_region(r)} for r in sms.regions()]}


@router.post("/auth/phone")
def set_phone(body: PhoneIn, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    try:
        number = sms.normalize(body.phone, _region(conn, body.region))
    except ValueError as e:
        raise HTTPException(422, str(e))
    _reauth(conn, user, body.password)
    conn.execute("UPDATE users SET mfa_phone=?, phone_verified=0, sms_mfa=0 WHERE id=?", (number, user["id"]))
    conn.commit()
    fresh = db.one(conn, "SELECT * FROM users WHERE id=?", (user["id"],))
    audit.log("auth.phone_changed", "medium", f"phone set to {sms.mask(number)}, not yet confirmed", actor(user), ip_of(request), conn=conn)
    ctx = {"ip": ip_of(request), "ua": request.headers.get("user-agent", "")}
    return _guard(lambda: mfa.send_sms_code(conn, fresh, "verify_phone", "", ctx))


class CodeBody(BaseModel):
    code: str = Field(max_length=12)


@router.post("/auth/email/verify")
def verify_email(body: CodeBody, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    fresh = db.one(conn, "SELECT * FROM users WHERE id=?", (user["id"],))
    if not mfa.check_code(conn, fresh, "verify_email", body.code):
        raise HTTPException(422, "That code is wrong or has expired. Ask for a new one.")
    conn.execute("UPDATE users SET email_verified=1 WHERE id=?", (user["id"],))
    conn.commit()
    audit.log("auth.email_verified", "info", f"{mfa.mask(fresh['email'])} confirmed", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


class Toggle(BaseModel):
    enabled: bool


@router.put("/auth/mfa/email")
def toggle_email(body: Toggle, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    fresh = db.one(conn, "SELECT * FROM users WHERE id=?", (user["id"],))
    if body.enabled and not (fresh["email"] and fresh["email_verified"]):
        raise HTTPException(409, "Confirm your e-mail address first.")
    if body.enabled and not mfa.policy(conn)["allowed"].get("email", True):
        raise HTTPException(409, "Your administrator has turned e-mail codes off.")
    conn.execute("UPDATE users SET email_mfa=? WHERE id=?", (int(body.enabled), user["id"]))
    conn.commit()
    audit.log("auth.email_mfa_changed", "medium", "e-mail codes " + ("turned on" if body.enabled else "turned off"), actor(user), ip_of(request), conn=conn)
    return {"ok": True}


@router.post("/auth/phone/resend")
def resend_phone(request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    fresh = db.one(conn, "SELECT * FROM users WHERE id=?", (user["id"],))
    ctx = {"ip": ip_of(request), "ua": request.headers.get("user-agent", "")}
    return _guard(lambda: mfa.send_sms_code(conn, fresh, "verify_phone", "", ctx))


@router.post("/auth/phone/verify")
def verify_phone(body: CodeBody, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    fresh = db.one(conn, "SELECT * FROM users WHERE id=?", (user["id"],))
    if not mfa.check_code(conn, fresh, "verify_phone", body.code):
        raise HTTPException(422, "That code is wrong, or it has expired (codes last five minutes). Ask for a new one.")
    conn.execute("UPDATE users SET phone_verified=1 WHERE id=?", (user["id"],))
    conn.commit()
    audit.log("auth.phone_verified", "info", f"{sms.mask(fresh['mfa_phone'])} confirmed", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


@router.put("/auth/mfa/sms")
def toggle_sms(body: Toggle, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    fresh = db.one(conn, "SELECT * FROM users WHERE id=?", (user["id"],))
    if body.enabled and not (fresh["mfa_phone"] and fresh["phone_verified"]):
        raise HTTPException(409, "Confirm your phone number first.")
    if body.enabled and not mfa.policy(conn)["allowed"].get("sms", True):
        raise HTTPException(409, "Your administrator has turned phone codes off.")
    conn.execute("UPDATE users SET sms_mfa=? WHERE id=?", (int(body.enabled), user["id"]))
    conn.commit()
    audit.log("auth.sms_mfa_changed", "medium", "phone codes " + ("turned on" if body.enabled else "turned off"), actor(user), ip_of(request), conn=conn)
    return {"ok": True}


@router.get("/auth/mfa/sms/config")
def sms_config(user=Depends(require("admin")), conn=Depends(db.get_conn)):
    return {"config": sms.public(conn), "demo_inbox": sms.demo_inbox(conn) if sms.load(conn)["provider"] == "demo" else []}


class SmsConfigIn(BaseModel):
    provider: str | None = None
    default_region: str | None = Field(default=None, max_length=2)
    telegram_token: str | None = Field(default=None, max_length=200)
    callmebot_key: str | None = Field(default=None, max_length=200)
    twilio_sid: str | None = Field(default=None, max_length=80)
    twilio_token: str | None = Field(default=None, max_length=200)
    twilio_from: str | None = Field(default=None, max_length=30)
    http_url: str | None = Field(default=None, max_length=300)
    http_method: str | None = None
    http_body: str | None = Field(default=None, max_length=400)
    http_headers: str | None = Field(default=None, max_length=400)
    http_key: str | None = Field(default=None, max_length=200)


@router.put("/auth/mfa/sms/config")
def sms_config_save(body: SmsConfigIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    try:
        sms.save(conn, body.model_dump(exclude_none=True))
    except ValueError as e:
        raise HTTPException(422, str(e))
    audit.log("admin.sms_config", "medium", f"phone-code route set to {sms.load(conn)['provider']}", actor(user), ip_of(request), conn=conn)
    return {"config": sms.public(conn)}


class SmsTest(BaseModel):
    phone: str = Field(max_length=40)
    region: str = Field(default="", max_length=2)


@router.post("/auth/mfa/sms/test")
def sms_test(body: SmsTest, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    try:
        number = sms.normalize(body.phone, _region(conn, body.region))
        route = sms.send(conn, number, smsfmt.test())
    except ValueError as e:
        raise HTTPException(422, str(e))
    except sms.SmsError as e:
        raise HTTPException(e.status, e.message)
    audit.log("admin.sms_test", "info", f"test message to {sms.mask(number)} by {route}", actor(user), ip_of(request), conn=conn)
    return {"ok": True, "route": route}


@router.put("/auth/mfa/push")
def toggle_push(body: Toggle, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    if body.enabled and not mfa.policy(conn)["allowed"].get("push", True):
        raise HTTPException(409, "Your administrator has turned push approval off.")
    conn.execute("UPDATE users SET push_enabled=? WHERE id=?", (int(body.enabled), user["id"]))
    conn.commit()
    audit.log("auth.push_mfa_changed", "medium", "push approval " + ("turned on" if body.enabled else "turned off"), actor(user), ip_of(request), conn=conn)
    return {"ok": True}


@router.delete("/auth/trusted/{device_id}")
def forget_device(device_id: int, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    n = conn.execute("DELETE FROM trusted_devices WHERE id=? AND user_id=?", (device_id, user["id"])).rowcount
    conn.commit()
    if not n:
        raise HTTPException(404, "No such device.")
    audit.log("auth.device_forgotten", "info", "a trusted device was removed", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


@router.delete("/auth/trusted")
def forget_all(request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    conn.execute("DELETE FROM trusted_devices WHERE user_id=?", (user["id"],))
    conn.commit()
    audit.log("auth.devices_forgotten", "medium", "every trusted device was removed", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


# --------------------------------------------------------------- the approving device
@router.get("/auth/push/pending")
def push_pending(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    return {"requests": mfa.pending_for(conn, user)}


class Answer(BaseModel):
    number: int | None = Field(default=None, ge=0, le=99)


@router.post("/auth/push/{cid}/answer")
def push_answer(cid: str, body: Answer, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    return {"result": _guard(lambda: mfa.answer_push(conn, user, cid, body.number, actor(user), ip_of(request)))}


# --------------------------------------------------------------- administrators
@router.get("/admin/mfa/policy")
def get_policy(user=Depends(require("admin")), conn=Depends(db.get_conn)):
    return {"policy": mfa.policy(conn), "methods": mfa.METHODS, "strengths": list(mfa.STRENGTH), "smtp_ready": mfa.smtp_ready(conn)}


class PolicyIn(BaseModel):
    password: str = Field(default="", max_length=200)
    min_strength: dict[str, str] = Field(default_factory=dict)
    allowed: dict[str, bool] = Field(default_factory=dict)
    remember_days: int | None = Field(default=None, ge=0, le=30)
    risk_based: bool | None = None
    email_ttl_min: int | None = Field(default=None, ge=3, le=30)


@router.put("/admin/mfa/policy")
def put_policy(body: PolicyIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    _reauth(conn, user, body.password)
    data = {k: v for k, v in body.model_dump().items() if k != "password" and v is not None}
    new = _guard(lambda: mfa.save_policy(conn, data))
    audit.log("admin.mfa_policy_changed", "high", "sign-in policy changed: " + ", ".join(sorted(data)), actor(user), ip_of(request), conn=conn)
    # tell everyone who now falls short: they will be asked to enrol at their next request
    return {"policy": new, "short": [u["username"] for u in mfa.assurance(conn) if not u["meets"]]}


@router.get("/admin/mfa/users")
def assurance(user=Depends(require("admin")), conn=Depends(db.get_conn)):
    return {"users": mfa.assurance(conn), "recovery": mfa.recovery_list(conn)}


class Confirm(BaseModel):
    password: str = Field(default="", max_length=200)


@router.post("/admin/mfa/users/{uid}/reset")
def reset(uid: int, body: Confirm, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    _reauth(conn, user, body.password)
    target = db.one(conn, "SELECT * FROM users WHERE id=? AND deleted IS NULL", (uid,))
    if not target:
        raise HTTPException(404, "No such user.")
    if target["id"] == user["id"]:
        raise HTTPException(409, "Remove your own methods from Settings, Account, so you are never left without one by accident.")
    mfa.reset_user(conn, target, user)
    return {"ok": True}


@router.post("/admin/mfa/recovery/{rid}/approve")
def recovery_approve(rid: int, body: Confirm, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    _reauth(conn, user, body.password)
    return _guard(lambda: mfa.approve_recovery(conn, rid, user))


@router.post("/admin/mfa/recovery/{rid}/deny")
def recovery_deny(rid: int, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    _guard(lambda: mfa.deny_recovery(conn, rid, user))
    return {"ok": True}
