import json
import random
import secrets
import threading
import time
from typing import Literal

import pyotp
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from . import audit, config, confirmtoken, crypto, db, kb, mailtpl, mfa, notify, security, siem, sms
from .security import actor, ip_of, require

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginIn(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=200)


class CodeIn(BaseModel):
    code: str = Field(default="", max_length=12)
    method: Literal["auto", "totp", "backup", "email", "sms", "recovery", "push"] = "auto"
    remember: bool = False


DEV_COOKIE, TRUST_COOKIE = "aegis_dev", "aegis_td"


class SetupIn(BaseModel):
    username: str = Field(max_length=32)
    password: str = Field(max_length=128)
    org_name: str = Field(min_length=2, max_length=80)
    kind: Literal["college", "retailer", "clinic"] = "college"
    demo: bool = True


def me_payload(user, csrf: str) -> dict:
    from . import routes_profile  # imported here: that module needs this one's dependencies, not the other way round

    conn = db.connect()
    try:
        pol = mfa.policy(conn)
        have, need = mfa.strength(conn, user, pol), mfa.required(pol, user["role"])
        passkeys = conn.execute("SELECT COUNT(*) FROM passkeys WHERE user_id=?", (user["id"],)).fetchone()[0]
        photo = conn.execute("SELECT updated FROM user_avatars WHERE user_id=?", (user["id"],)).fetchone()
    finally:
        conn.close()
    return {"id": user["id"], "username": user["username"], "role": user["role"], "mfa_enabled": bool(user["mfa_enabled"]), "passkeys": passkeys, "sso": bool(user.get("sso")),
            "name": user.get("full_name", ""), "prefs": routes_profile.prefs_of(user), "has_photo": bool(photo), "photo_v": photo["updated"] if photo else None, "availability": user.get("availability", "available"), "avatar_color": user.get("avatar_color", "") or "indigo", "push_enabled": bool(user.get("push_enabled")), "mfa_setup_required": have < need, "mfa_required": mfa.STRENGTH_LABEL[need], "mfa_strength": mfa.STRENGTH_LABEL[have],
            "must_change": bool(user["must_change"]), "csrf": csrf,
            "session_ends": (user.get("session_created") or time.time()) + config.SESSION_ABSOLUTE}


def _users_count(conn) -> int:
    return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]


def seed_org(conn, name: str, kind: str, demo: bool) -> None:
    preset = kb.PROFILES[kind]
    conn.execute("INSERT OR REPLACE INTO org VALUES (1,?,?,?,?,?)", (name, kind, preset["size"], json.dumps(preset["tags"]), time.time()))
    if demo:  # realistic starting assessment: weaker on IoT, privacy and detection
        rnd, bias = random.Random(42), {"intrusion": -1, "iot": -1, "privacy": -1, "access": 1, "email": 1}
        from . import engine

        for cid in sorted(engine.applicable_control_ids(preset["tags"])):  # sorted: the demo data is identical on every run
            c = kb.CONTROL_INDEX[cid]
            lvl = max(0, min(4, rnd.choice([1, 2, 2, 3, 3, 4]) + bias.get(c["domain"], 0)))
            conn.execute("INSERT OR REPLACE INTO answers (control_id, level, note, updated, updated_by, evidence) VALUES (?,?,?,?,?,?)",
                         (cid, lvl, "", time.time(), "demo-seed", "Demo data: sample evidence" if lvl >= 3 else ""))
    conn.commit()


@router.get("/status")
def status(conn=Depends(db.get_conn)):
    return {"setup_needed": _users_count(conn) == 0,
            "profiles": {k: {"label": v["label"], "blurb": v["blurb"]} for k, v in kb.PROFILES.items()}}


@router.post("/setup")
def setup(body: SetupIn, request: Request, response: Response, conn=Depends(db.get_conn)):
    if _users_count(conn) > 0:
        raise HTTPException(409, "Setup has already been completed.")
    if not security.USERNAME_RE.match(body.username):
        raise HTTPException(422, "Username must be 3-32 letters, digits, dot, dash or underscore.")
    problems = security.password_problems(body.password, body.username)
    if problems:
        raise HTTPException(422, "Password needs: " + ", ".join(problems) + ".")
    # one atomic statement: two simultaneous setup requests cannot both create an administrator
    db.advisory(conn, 7462)  # PostgreSQL runs statements concurrently, so also serialise across workers
    cur = conn.execute("INSERT INTO users (username, pw_hash, role, created) SELECT ?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM users)",
                       (body.username, crypto.hash_password(body.password), "admin", time.time()))
    conn.commit()
    if cur.rowcount != 1:
        raise HTTPException(409, "Setup has already been completed.")
    seed_org(conn, body.org_name.strip(), body.kind, body.demo)
    user = db.one(conn, "SELECT * FROM users WHERE id=?", (cur.lastrowid,))
    audit.log("admin.setup_completed", "info", f"organisation '{body.org_name}' ({body.kind}) created", actor(user), ip_of(request), conn=conn)
    sid, csrf = security.new_session(conn, user["id"])
    security.set_cookie(response, sid)
    if body.demo:  # give the SIEM something to show straight away
        siem.start_background()
        threading.Timer(4, siem.simulate, args=("brute_force",)).start()
        threading.Timer(9, siem.simulate, args=("cloud_misconfig",)).start()
    return me_payload(user, csrf)


def _finish(conn, user, request, response, method: str, outcome: str = "success", remember: bool = False, pol: dict | None = None):
    """Everything that happens once someone is fully signed in: the session, the device cookie, the history entry and, for an unusual sign-in, a notice by e-mail."""
    ip, ua = ip_of(request), request.headers.get("user-agent", "")
    pol = pol or mfa.policy(conn)
    dev = request.cookies.get(DEV_COOKIE)
    risk = mfa.assess(conn, user, ip, ua, dev, pol)
    if not dev:
        dev = secrets.token_urlsafe(24)
        risk["device"] = mfa._tok_hash(dev)
    response.set_cookie(DEV_COOKIE, dev, httponly=True, samesite="strict", secure=config.SECURE_COOKIES, path="/", max_age=365 * 86400)
    if remember and pol["remember_days"] > 0 and method != "recovery":
        token = mfa.trust_device(conn, user, ip, ua, pol["remember_days"])
        response.set_cookie(TRUST_COOKIE, token, httponly=True, samesite="strict", secure=config.SECURE_COOKIES, path="/", max_age=pol["remember_days"] * 86400)
    mfa.record(conn, user["id"], ip, ua, risk, outcome, method)
    base = config.base_url(request)  # worked out now: the request is gone by the time the thread runs
    if risk["level"] != "low" and user.get("notice_signin", 1) and user.get("email_verified") and user.get("email") and mfa.smtp_ready(conn):
        def tell():  # the sign-in has already succeeded; a slow mail server must not hold it up
            c = db.connect()
            try:
                subject, text, html = mailtpl.render("new_signin", {"user": user["username"], "ip": ip, "device": mfa.device_name(ua), "ts": time.time(), "reasons": risk["reasons"],
                                                                                                      "url": f"{base}/settings" if base else ""})
                notify.send_mail(notify.load(c), [user["email"]], subject, text, html=html)
            except Exception:
                pass
            finally:
                c.close()
        threading.Thread(target=tell, daemon=True, name="signin-notice").start()
    return risk


@router.post("/login")
def login(body: LoginIn, request: Request, response: Response, conn=Depends(db.get_conn)):
    ip, ua = ip_of(request), request.headers.get("user-agent", "")
    user = db.one(conn, "SELECT * FROM users WHERE username=? AND deleted IS NULL", (body.username,))
    result = security.check_password(conn, user, body.password, ip)
    if result != "ok":  # one message for wrong user / wrong password / locked: no account enumeration
        if user:
            mfa.record(conn, user["id"], ip, ua, None, "password_failed")
        raise HTTPException(401, "Invalid credentials, or the account is locked or switched off.")
    pol = mfa.policy(conn)
    risk = mfa.assess(conn, user, ip, ua, request.cookies.get(DEV_COOKIE), pol)
    trusted = mfa.is_trusted(conn, user, request.cookies.get(TRUST_COOKIE))
    plan = mfa.decide(conn, user, risk, pol, trusted)
    if risk["level"] != "low":
        audit.log("auth.risky_signin", "high" if risk["level"] == "high" else "medium", f"risk {risk['score']}: " + "; ".join(risk["reasons"]), actor(user), ip, conn=conn)
    if not plan["skip"]:
        sid, csrf = security.new_session(conn, user["id"], pending=True)
        security.set_cookie(response, sid)
        offered = list(plan["methods"])
        if user["mfa_enabled"]:
            offered.append("backup")
        return {"mfa_required": True, "methods": offered, "risk": {"level": risk["level"], "reasons": risk["reasons"]}, "remember_days": pol["remember_days"], "email_to": mfa.mask(user["email"]) if "email" in offered else "", "phone_to": sms.mask(user["mfa_phone"]) if "sms" in offered else ""}
    sid, csrf = security.new_session(conn, user["id"])  # fresh id on login: no session fixation
    security.set_cookie(response, sid)
    _finish(conn, user, request, response, "trusted device" if trusted and plan["why"] == "trusted device" else "password", "trusted" if plan["why"] == "trusted device" else "success", pol=pol)
    audit.log("auth.login", "info", "login success" + (" (trusted device)" if plan["why"] == "trusted device" else ""), actor(user), ip, conn=conn)
    return {"mfa_required": False, "user": me_payload(user, csrf)}


@router.post("/mfa")
def mfa_step(body: CodeIn, request: Request, response: Response, conn=Depends(db.get_conn)):
    ip = ip_of(request)
    sess = security.load_session(conn, request)
    if not sess or not sess["pending_mfa"]:
        raise HTTPException(401, "Sign in again.")
    user = db.one(conn, "SELECT * FROM users WHERE id=? AND deleted IS NULL", (sess["user_id"],))
    if not user:
        raise HTTPException(401, "Sign in again.")
    pol = mfa.policy(conn)
    code, method = body.code.strip(), body.method
    if method == "auto":
        method = "backup" if "-" in code else "totp"
    if method in ("totp", "email", "sms", "push") and not pol["allowed"].get(method, True):
        raise HTTPException(403, "Your administrator has turned that method off.")
    ok = False
    if not user["locked_until"] > time.time() and not security.is_disabled(user):
        if method == "totp":
            ok = security.verify_totp(conn, user, code)
        elif method == "backup":
            ok = security.use_backup_code(conn, user["id"], code)
        elif method == "email":
            ok = mfa.check_code(conn, user, "email", code, sess["sid_hash"])
        elif method == "sms":
            ok = mfa.check_code(conn, user, "sms", code, sess["sid_hash"])
        elif method == "recovery":
            ok = mfa.use_recovery_code(conn, user["id"], code)
        elif method == "push":
            ok = mfa.consume_push(conn, user, sess["sid_hash"])
            if not ok:
                raise HTTPException(409, "Not approved yet.")  # waiting is not a failed attempt
    if not ok:
        failed = user["failed"] + 1
        if failed >= config.MAX_FAILS:
            conn.execute("UPDATE users SET failed=0, locked_until=? WHERE id=?", (time.time() + config.LOCK_SECONDS, user["id"]))
            conn.execute("DELETE FROM sessions WHERE sid_hash=?", (sess["sid_hash"],))
            audit.log("auth.account_locked", "high", "too many wrong MFA codes", actor(user), ip, conn=conn)
        else:
            conn.execute("UPDATE users SET failed=? WHERE id=?", (failed, user["id"]))
            audit.log("auth.mfa_failed", "medium", f"attempt {failed} ({method})", actor(user), ip, conn=conn)
        conn.commit()
        left = max(0, config.MAX_FAILS - failed)
        raise HTTPException(401, f"Invalid or expired code. {left} attempt{'s' if left != 1 else ''} left before a short lock. Codes depend on your phone's clock: set its date and time to automatic. A recovery code works once.")
    conn.execute("DELETE FROM sessions WHERE sid_hash=?", (sess["sid_hash"],))
    conn.execute("UPDATE users SET failed=0 WHERE id=?", (user["id"],))
    if method == "recovery":  # someone got in by being vouched for: end every other session and forget every trusted device
        conn.execute("DELETE FROM sessions WHERE user_id=?", (user["id"],))
        conn.execute("DELETE FROM trusted_devices WHERE user_id=?", (user["id"],))
    conn.commit()
    sid, csrf = security.new_session(conn, user["id"])
    security.set_cookie(response, sid)
    _finish(conn, user, request, response, method, remember=body.remember, pol=pol)
    audit.log("auth.login", "high" if method == "recovery" else "info", f"login success (MFA: {method})", actor(user), ip, conn=conn)
    return {"user": me_payload(user, csrf), "recovery_login": method == "recovery"}


@router.post("/logout")
def logout(request: Request, response: Response, conn=Depends(db.get_conn)):
    sess = security.load_session(conn, request)
    if sess:
        audit.log("auth.logout", "info", "logout", f"user:{sess['user_id']}", ip_of(request), conn=conn)
    security.end_session(conn, request)
    response.delete_cookie(security.COOKIE, path="/")
    return {"ok": True}


@router.get("/me")
def me(user=Depends(require("viewer"))):
    return me_payload(user, user["csrf"])


@router.post("/mfa/setup")
def mfa_setup(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    if user["mfa_enabled"]:
        raise HTTPException(409, "MFA is already enabled.")
    secret = pyotp.random_base32()
    conn.execute("UPDATE users SET totp_sealed=? WHERE id=?", (crypto.seal(secret.encode(), f"totp:{user['id']}".encode()), user["id"]))
    conn.commit()
    return {"secret": secret, "uri": pyotp.TOTP(secret).provisioning_uri(name=user["username"], issuer_name="Aegis")}


@router.post("/mfa/enable")
def mfa_enable(body: CodeIn, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    fresh = db.one(conn, "SELECT * FROM users WHERE id=?", (user["id"],))
    if not fresh["totp_sealed"] or not security.verify_totp(conn, fresh, body.code.strip()):
        raise HTTPException(422, "That code was not valid. Check your authenticator clock and try again.")
    conn.execute("UPDATE users SET mfa_enabled=1 WHERE id=?", (user["id"],))
    conn.commit()
    audit.log("auth.mfa_enabled", "info", "TOTP enabled", actor(user), ip_of(request), conn=conn)
    mfa.notify_user(conn, fresh, "mfa_changed", {"what": "An authenticator app was added to your account", "ip": ip_of(request), "ua": request.headers.get("user-agent", ""), "url": config.PUBLIC_URL + "/settings" if config.PUBLIC_URL else ""})
    return {"ok": True, "backup_codes": security.generate_backup_codes(conn, user["id"])}


class PasswordIn(BaseModel):
    current: str = Field(max_length=200)
    new: str = Field(max_length=128)


@router.post("/password")
def change_password(body: PasswordIn, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    fresh = db.one(conn, "SELECT * FROM users WHERE id=?", (user["id"],))
    # the current password, or a token from /api/auth/confirm (passkey, authenticator or e-mail code): someone who cannot recall the old password can still prove it is them
    if not confirmtoken.consume(conn, user["id"], body.current) and security.check_password(conn, fresh, body.current, ip_of(request)) != "ok":
        raise HTTPException(403, "Confirmation failed. Confirm it is you again.")
    problems = security.password_problems(body.new, user["username"])
    if problems:
        raise HTTPException(422, "Password needs: " + ", ".join(problems) + ".")
    if crypto.verify_password(body.new, fresh["pw_hash"]):
        raise HTTPException(422, "Choose a password you have not used just now.")
    conn.execute("UPDATE users SET pw_hash=?, must_change=0 WHERE id=?", (crypto.hash_password(body.new), user["id"]))
    conn.execute("DELETE FROM sessions WHERE user_id=? AND csrf != ?", (user["id"], user["csrf"]))  # sign out every other device
    conn.execute("DELETE FROM trusted_devices WHERE user_id=?", (user["id"],))  # and stop trusting any browser that skipped the second step
    conn.commit()
    audit.log("auth.password_changed", "medium", "password changed; other sessions revoked", actor(user), ip_of(request), conn=conn)
    mfa.notify_user(conn, fresh, "password_changed", {"ip": ip_of(request), "ua": request.headers.get("user-agent", ""), "url": config.PUBLIC_URL + "/settings" if config.PUBLIC_URL else ""})
    return {"ok": True}


class PasswordConfirm(BaseModel):
    password: str = Field(max_length=200)


@router.post("/mfa/backup-codes")
def new_backup_codes(body: PasswordConfirm, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    fresh = db.one(conn, "SELECT * FROM users WHERE id=?", (user["id"],))
    if not fresh["mfa_enabled"]:
        raise HTTPException(409, "Enable two-step verification first.")
    if not confirmtoken.consume(conn, user["id"], body.password) and security.check_password(conn, fresh, body.password, ip_of(request)) != "ok":
        raise HTTPException(403, "Confirmation failed. Confirm it is you again.")
    audit.log("auth.backup_codes_regenerated", "medium", "new recovery codes issued", actor(user), ip_of(request), conn=conn)
    return {"backup_codes": security.generate_backup_codes(conn, user["id"])}


@router.get("/security")
def my_security(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    left = conn.execute("SELECT COUNT(*) FROM backup_codes WHERE user_id=? AND used=0", (user["id"],)).fetchone()[0]
    return {"mfa_enabled": bool(user["mfa_enabled"]), "backup_codes_left": left}
