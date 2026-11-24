"""Passkeys (WebAuthn). A passkey is a phishing-resistant credential held on the user's device; registering one with user verification
(fingerprint, face, PIN) counts as a second factor, so a signed-in passkey satisfies the privileged-account MFA rule.

The relying-party id is the host name the app was opened at, and it must be on an allow-list (localhost by default, extend with
SECUREAPP_ALLOWED_HOSTS), so a forged Host header cannot make the server accept a credential for another site.
Passkey sign-in is usernameless (discoverable credentials) and every challenge is single-use and expires in five minutes.
"""
import json
import secrets
import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from webauthn import generate_authentication_options, generate_registration_options, options_to_json, verify_authentication_response, verify_registration_response
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor, ResidentKeyRequirement, UserVerificationRequirement

from . import audit, config, db, security
from .routes_auth import me_payload
from .security import actor, ip_of, require

router = APIRouter(prefix="/api/auth/passkeys", tags=["identity"])
TTL = 300
RP_NAME = "Aegis"


def rp(request: Request) -> tuple:
    host = request.headers.get("host", "").lower()
    name = host.rsplit(":", 1)[0] if not host.startswith("[") else host
    if not config.passkey_host_ok(name):
        audit.log("auth.passkey_address_refused", "low", f"opened at {name[:60]}", "anonymous", ip_of(request))  # otherwise this failure leaves no trace at all
        raise HTTPException(400, "Passkeys work only when Aegis is opened at an approved address such as http://localhost:8000. An administrator can add the address (or a pattern such as *.ngrok-free.dev) with SECUREAPP_ALLOWED_HOSTS.")
    scheme = "https" if request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https" else "http"
    return name, f"{scheme}://{host}"


def _issue(conn, kind: str, challenge: bytes, user_id: int | None) -> str:
    token = secrets.token_urlsafe(24)
    now = time.time()
    conn.execute("DELETE FROM challenges WHERE exp < ?", (now,))
    conn.execute("INSERT INTO challenges (token, kind, user_id, challenge, exp) VALUES (?,?,?,?,?)", (token, kind, user_id, bytes_to_base64url(challenge), now + TTL))
    conn.commit()
    return token


def _consume(conn, token: str, kind: str):
    """Single use: the row is deleted whether or not verification then succeeds."""
    row = db.one(conn, "SELECT * FROM challenges WHERE token=? AND kind=?", (token, kind))
    conn.execute("DELETE FROM challenges WHERE token=?", (token,))
    conn.commit()
    if not row or row["exp"] < time.time():
        raise HTTPException(400, "That request expired. Start again.")
    return row


@router.get("")
def list_passkeys(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    return db.rows(conn, "SELECT id, name, created, last_used, backed_up FROM passkeys WHERE user_id=? ORDER BY id", (user["id"],))


@router.post("/register/options")
def register_options(request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    rp_id, _ = rp(request)
    existing = [PublicKeyCredentialDescriptor(id=base64url_to_bytes(r["cred_id"])) for r in db.rows(conn, "SELECT cred_id FROM passkeys WHERE user_id=?", (user["id"],))]
    opts = generate_registration_options(
        rp_id=rp_id, rp_name=RP_NAME, user_id=str(user["id"]).encode(), user_name=user["username"], user_display_name=user["username"],
        exclude_credentials=existing,
        authenticator_selection=AuthenticatorSelectionCriteria(resident_key=ResidentKeyRequirement.REQUIRED, user_verification=UserVerificationRequirement.REQUIRED))
    return {"token": _issue(conn, "reg", opts.challenge, user["id"]), "options": json.loads(options_to_json(opts))}


class RegisterIn(BaseModel):
    token: str = Field(max_length=100)
    credential: dict
    name: str = Field(default="Passkey", max_length=40)


@router.post("/register/verify")
def register_verify(body: RegisterIn, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    rp_id, origin = rp(request)
    ch = _consume(conn, body.token, "reg")
    if ch["user_id"] != user["id"]:
        raise HTTPException(400, "That request expired. Start again.")
    try:
        v = verify_registration_response(credential=body.credential, expected_challenge=base64url_to_bytes(ch["challenge"]), expected_rp_id=rp_id,
                                         expected_origin=origin, require_user_verification=True)
    except Exception as e:
        audit.log("auth.passkey_register_failed", "medium", type(e).__name__, actor(user), ip_of(request), conn=conn)
        raise HTTPException(422, "The passkey could not be verified. Make sure you approved it with your fingerprint, face or device PIN.")
    cid = bytes_to_base64url(v.credential_id)
    if db.one(conn, "SELECT 1 FROM passkeys WHERE cred_id=?", (cid,)):
        raise HTTPException(409, "That passkey is already registered.")
    conn.execute("INSERT INTO passkeys (user_id, cred_id, public_key, sign_count, name, backed_up, created) VALUES (?,?,?,?,?,?,?)",
                 (user["id"], cid, bytes_to_base64url(v.credential_public_key), v.sign_count, body.name.strip() or "Passkey", int(bool(v.credential_backed_up)), time.time()))
    conn.commit()
    audit.log("auth.passkey_registered", "medium", f"{body.name[:30]} backed_up={bool(v.credential_backed_up)}", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


@router.delete("/{pid}")
def delete_passkey(pid: int, request: Request, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    if not conn.execute("DELETE FROM passkeys WHERE id=? AND user_id=?", (pid, user["id"])).rowcount:
        raise HTTPException(404, "No such passkey.")
    conn.commit()
    audit.log("auth.passkey_removed", "medium", f"passkey {pid}", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


# ------------------------------------------------------------------ sign in (no session yet)
@router.post("/login/options")
def login_options(request: Request, conn=Depends(db.get_conn)):
    rp_id, _ = rp(request)
    opts = generate_authentication_options(rp_id=rp_id, user_verification=UserVerificationRequirement.REQUIRED)
    return {"token": _issue(conn, "auth", opts.challenge, None), "options": json.loads(options_to_json(opts))}


class LoginIn(BaseModel):
    token: str = Field(max_length=100)
    credential: dict


@router.post("/login/verify")
def login_verify(body: LoginIn, request: Request, response: Response, conn=Depends(db.get_conn)):
    ip = ip_of(request)
    rp_id, origin = rp(request)
    ch = _consume(conn, body.token, "auth")
    fail = HTTPException(401, "That passkey was not recognised.")
    pk = db.one(conn, "SELECT * FROM passkeys WHERE cred_id=?", (str(body.credential.get("id", "")),))
    if not pk:
        audit.log("auth.passkey_unknown", "medium", "unknown credential", "system", ip, conn=conn)
        raise HTTPException(401, "This device offered a passkey for Aegis that this server does not have. It may have been created on another copy of Aegis, or removed here. Sign in with your password and code, then add the passkey again.")
    user = db.one(conn, "SELECT * FROM users WHERE id=? AND deleted IS NULL", (pk["user_id"],))
    if not user or user["locked_until"] > time.time() or security.is_disabled(user):
        raise fail
    try:
        v = verify_authentication_response(credential=body.credential, expected_challenge=base64url_to_bytes(ch["challenge"]), expected_rp_id=rp_id, expected_origin=origin,
                                           credential_public_key=base64url_to_bytes(pk["public_key"]), credential_current_sign_count=pk["sign_count"], require_user_verification=True)
    except Exception as e:
        if "sign count" in str(e).lower():  # the library refuses a counter that did not advance, which can mean a cloned authenticator
            audit.log("auth.passkey_clone_suspected", "critical", "signature counter did not advance", actor(user), ip, conn=conn)
        else:
            audit.log("auth.passkey_failed", "medium", type(e).__name__, actor(user), ip, conn=conn)
        raise fail
    if pk["sign_count"] and v.new_sign_count <= pk["sign_count"]:  # a counter that did not advance can mean a cloned authenticator
        audit.log("auth.passkey_clone_suspected", "critical", f"counter {v.new_sign_count} <= {pk['sign_count']}", actor(user), ip, conn=conn)
        raise fail
    conn.execute("UPDATE passkeys SET sign_count=?, last_used=? WHERE id=?", (v.new_sign_count, time.time(), pk["id"]))
    conn.execute("UPDATE users SET failed=0 WHERE id=?", (user["id"],))
    conn.commit()
    sid, csrf = security.new_session(conn, user["id"])
    security.set_cookie(response, sid)
    audit.log("auth.login", "info", "login success (passkey)", actor(user), ip, conn=conn)
    return {"user": me_payload(user, csrf)}


# =========================================================================== SSO (OpenID Connect)
from fastapi.responses import RedirectResponse  # noqa: E402

from . import sso  # noqa: E402

sso_router = APIRouter(prefix="/api", tags=["identity"])


def _fail_redirect(msg: str) -> RedirectResponse:
    return RedirectResponse("/?sso_error=" + __import__("urllib.parse", fromlist=["quote"]).quote(msg[:160]), status_code=303)


@sso_router.get("/auth/sso/status")
def sso_status(conn=Depends(db.get_conn)):
    c = sso.load(conn)
    return {"enabled": bool(c["enabled"] and c["issuer"] and c["client_id"] and c["client_secret"]), "label": c["label"]}


@sso_router.get("/auth/sso/start")
def sso_start(request: Request, conn=Depends(db.get_conn)):
    cfg = sso.load(conn)
    if not cfg["enabled"]:
        raise HTTPException(404, "Single sign-on is not enabled.")
    _, origin = rp(request)
    state, nonce, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(24), secrets.token_urlsafe(48)
    redirect_uri = origin + "/api/auth/sso/callback"
    try:
        url = sso.authorize_url(cfg, redirect_uri, state, nonce, verifier)
    except (sso.SsoError, ValueError) as e:
        audit.log("auth.sso_failed", "medium", str(e)[:120], "system", ip_of(request), conn=conn)
        return _fail_redirect(str(e))
    conn.execute("DELETE FROM challenges WHERE exp < ?", (time.time(),))
    conn.execute("INSERT INTO challenges (token, kind, user_id, challenge, exp) VALUES (?,?,?,?,?)",
                 (state, "sso", None, json.dumps({"v": verifier, "n": nonce, "r": redirect_uri}), time.time() + TTL))
    conn.commit()
    return RedirectResponse(url, status_code=303)


@sso_router.get("/auth/sso/callback")
def sso_callback(request: Request, code: str = "", state: str = "", error: str = "", conn=Depends(db.get_conn)):
    ip = ip_of(request)
    row = db.one(conn, "SELECT * FROM challenges WHERE token=? AND kind='sso'", (state[:100],))
    conn.execute("DELETE FROM challenges WHERE token=?", (state[:100],))  # single use
    conn.commit()
    if not row or row["exp"] < time.time():
        audit.log("auth.sso_failed", "medium", "unknown or expired state", "system", ip, conn=conn)
        return _fail_redirect("That sign-in link expired. Try again.")
    if error or not code:
        audit.log("auth.sso_failed", "low", f"provider error {error[:40]}", "system", ip, conn=conn)
        return _fail_redirect("The identity provider did not complete the sign-in.")
    ctx = json.loads(row["challenge"])
    cfg = sso.load(conn)
    try:
        claims = sso.exchange(cfg, code, ctx["r"], ctx["v"], ctx["n"])
        user = sso.login(conn, cfg, claims)
    except sso.SsoError as e:
        audit.log("auth.sso_failed", "medium", str(e)[:120], "system", ip, conn=conn)
        return _fail_redirect(str(e))
    if user["locked_until"] > time.time() or security.is_disabled(user):
        return _fail_redirect("This account is locked or switched off.")
    sid, csrf = security.new_session(conn, user["id"])
    resp = RedirectResponse("/", status_code=303)
    security.set_cookie(resp, sid)
    audit.log("auth.login", "info", f"login success (SSO, {claims['iss'][:50]})", actor(user), ip, conn=conn)
    return resp


class SsoSettings(BaseModel):
    enabled: bool | None = None
    label: str | None = None
    issuer: str | None = None
    client_id: str | None = None
    client_secret: str | None = Field(default=None, max_length=500)
    scopes: str | None = None
    allowed_domains: list[str] | None = None
    default_role: str | None = None
    role_claim: str | None = None
    role_map: dict[str, str] | None = None
    auto_provision: bool | None = None


@sso_router.get("/sso/settings")
def sso_get_settings(request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    try:
        callback = rp(request)[1] + "/api/auth/sso/callback"
    except HTTPException:
        callback = ""
    return {**sso.public(conn), "callback_url": callback}


@sso_router.put("/sso/settings")
def sso_put_settings(body: SsoSettings, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    try:
        sso.save(conn, body.model_dump(exclude_none=True))
    except ValueError as e:
        raise HTTPException(422, str(e))
    audit.log("admin.sso_settings", "high", "secret replaced" if body.client_secret else "settings changed", actor(user), ip_of(request), conn=conn)
    return sso_get_settings(request, user, conn)


@sso_router.post("/sso/test")
def sso_test(user=Depends(require("admin")), conn=Depends(db.get_conn)):
    cfg = sso.load(conn)
    if not cfg["issuer"]:
        raise HTTPException(409, "Enter the issuer URL first.")
    sso._disc.clear()
    try:
        d = sso.discovery(cfg)
    except (sso.SsoError, ValueError) as e:
        raise HTTPException(502, str(e))
    return {"ok": True, "issuer": d["issuer"], "endpoints": [k for k in ("authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint") if k in d]}
