"""Confirm it is you, by whichever method you have: the step in front of every sensitive action.

GET  /api/auth/confirm/methods  what this account can use right now
POST /api/auth/confirm/start    send an e-mail or phone code, or begin a passkey check
POST /api/auth/confirm          prove it; the answer is a single-use token the sensitive endpoints accept in place of the password
"""
import json
import time
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from webauthn import generate_authentication_options, options_to_json, verify_authentication_response
from webauthn.helpers import base64url_to_bytes
from webauthn.helpers.structs import PublicKeyCredentialDescriptor, UserVerificationRequirement

from . import audit, config, confirmtoken, db, mfa, security
from .routes_identity import _consume, _issue, rp
from .security import actor, ip_of, require

router = APIRouter(prefix="/api/auth/confirm", tags=["confirm"])
LABELS = {
    "password": ("Password", "Type the password for this account"),
    "passkey": ("Passkey", "Use your fingerprint, face, PIN or security key"),
    "totp": ("Authenticator app", "A 6-digit code from your app, or a backup code"),
    "email": ("E-mail code", "We send a 6-digit code to your address"),
    "sms": ("Phone code", "We send a 6-digit code to your phone"),
}


def _fresh(conn, user):
    row = db.one(conn, "SELECT * FROM users WHERE id=? AND deleted IS NULL", (user["id"],))
    if not row:
        raise HTTPException(401, "Sign in again.")
    return row


def _available(conn, row) -> list[str]:
    pol = mfa.policy(conn)
    have = mfa.usable(pol, mfa.enrolled(conn, row))
    out = [] if row["sso"] else ["password"]
    out += [m for m in ("passkey", "totp", "email", "sms") if m in have]
    return out


def _miss(conn, row, ip: str, method: str, why: str) -> HTTPException:
    """A wrong answer counts against the same lock as a wrong sign-in, so this cannot be used to guess."""
    failed = row["failed"] + 1
    if failed >= config.MAX_FAILS:
        conn.execute("UPDATE users SET failed=0, locked_until=? WHERE id=?", (time.time() + config.LOCK_SECONDS, row["id"]))
        audit.log("auth.account_locked", "high", "too many wrong confirmations", actor(row), ip, conn=conn)
    else:
        conn.execute("UPDATE users SET failed=? WHERE id=?", (failed, row["id"]))
        audit.log("auth.confirm_failed", "medium", f"attempt {failed} ({method})", actor(row), ip, conn=conn)
    conn.commit()
    return HTTPException(401, why)


@router.get("/methods")
def methods(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    row = _fresh(conn, user)
    out = []
    for m in _available(conn, row):
        label, hint = LABELS[m]
        if m == "email":
            hint = f"We send a 6-digit code to {mfa.mask(row['email'])}"
        elif m == "sms":
            tail = str(row.get("mfa_phone") or "")[-2:]
            hint = f"We send a 6-digit code to the number ending {tail}" if tail else hint
        out.append({"id": m, "label": label, "hint": hint})
    return {"sso": bool(row["sso"]), "methods": out}


class StartIn(BaseModel):
    method: Literal["email", "sms", "passkey"]


@router.post("/start")
def start(body: StartIn, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    row = _fresh(conn, user)
    if body.method not in _available(conn, row):
        raise HTTPException(409, "That way of confirming is not set up for this account.")
    ip, ua = ip_of(request), request.headers.get("user-agent", "")
    if body.method == "passkey":
        rp_id, _ = rp(request)
        creds = db.rows(conn, "SELECT cred_id FROM passkeys WHERE user_id=?", (row["id"],))
        opts = generate_authentication_options(rp_id=rp_id, user_verification=UserVerificationRequirement.REQUIRED, allow_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(c["cred_id"])) for c in creds])
        return {"token": _issue(conn, "cauth", opts.challenge, row["id"]), "options": json.loads(options_to_json(opts))}
    sess = security.load_session(conn, request)
    ctx = {"ip": ip, "ua": ua, "url": config.PUBLIC_URL, "reasons": ["confirming a sensitive action"]}
    try:
        return mfa.send_code(conn, row, "email", sess["sid_hash"], ctx) if body.method == "email" else mfa.send_sms_code(conn, row, "sms", sess["sid_hash"], ctx)
    except mfa.MfaError as e:
        raise HTTPException(e.status, str(e))


class ConfirmIn(BaseModel):
    method: Literal["password", "passkey", "totp", "email", "sms"]
    code: str = Field(default="", max_length=200)
    token: str = Field(default="", max_length=100)
    credential: dict | None = None


@router.post("")
def confirm(body: ConfirmIn, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    row = _fresh(conn, user)
    ip = ip_of(request)
    if body.method not in _available(conn, row):
        raise HTTPException(409, "That way of confirming is not set up for this account.")
    if row["locked_until"] > time.time():
        raise HTTPException(429, "Too many wrong answers. Try again in a few minutes.")
    sess = security.load_session(conn, request)
    code, ok = body.code.strip(), False
    if body.method == "password":
        if security.check_password(conn, row, body.code, ip) != "ok":
            raise HTTPException(401, "That password is not right.")
        ok = True
    elif body.method == "totp":
        ok = security.verify_totp(conn, row, code) if "-" not in code else security.use_backup_code(conn, row["id"], code)
        if not ok:
            raise _miss(conn, row, ip, "totp", "That code is not right or has expired.")
    elif body.method in ("email", "sms"):
        ok = mfa.check_code(conn, row, body.method, code, sess["sid_hash"] if sess else None)
        if not ok:
            raise _miss(conn, row, ip, body.method, "That code is not right or has expired. Ask for a new one.")
    elif body.method == "passkey":
        rp_id, origin = rp(request)
        ch = _consume(conn, body.token, "cauth")
        if ch["user_id"] != row["id"] or not body.credential:
            raise _miss(conn, row, ip, "passkey", "That passkey was not recognised.")
        pk = db.one(conn, "SELECT * FROM passkeys WHERE cred_id=? AND user_id=?", (str(body.credential.get("id", "")), row["id"]))
        if not pk:
            raise _miss(conn, row, ip, "passkey", "That passkey is not registered to your account.")
        try:
            v = verify_authentication_response(credential=body.credential, expected_challenge=base64url_to_bytes(ch["challenge"]), expected_rp_id=rp_id, expected_origin=origin,
                                               credential_public_key=base64url_to_bytes(pk["public_key"]), credential_current_sign_count=pk["sign_count"], require_user_verification=True)
        except Exception as e:
            audit.log("auth.passkey_failed", "medium", f"on confirm: {type(e).__name__}", actor(row), ip, conn=conn)
            raise _miss(conn, row, ip, "passkey", "That passkey was not recognised.")
        conn.execute("UPDATE passkeys SET sign_count=?, last_used=? WHERE id=?", (v.new_sign_count, time.time(), pk["id"]))
        conn.commit()
        ok = True
    if not ok:
        raise HTTPException(401, "Could not confirm.")
    if row["failed"]:
        conn.execute("UPDATE users SET failed=0 WHERE id=?", (row["id"],))
        conn.commit()
    audit.log("auth.confirmed", "info", f"identity confirmed ({body.method})", actor(row), ip, conn=conn)
    return {"token": confirmtoken.PREFIX + confirmtoken.issue(conn, row["id"]), "method": body.method, "expires_in": confirmtoken.TTL}
