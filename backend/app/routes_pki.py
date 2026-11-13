"""Cryptography lab: the internal certificate authority, certificates, digital signatures, encryption and decryption (see pki.py).
Issuing and revoking certificates is an administrator action that needs the password again; using a certificate to sign or decrypt is an analyst action. Every operation is audited."""
import json

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from . import audit, db, pki
from .routes_data import _reauth
from .security import actor, ip_of, require

router = APIRouter(prefix="/api/pki", tags=["pki"])
Data = Field(default="", max_length=7_000_000)  # base64 or text; the real limit is checked on the decoded bytes


def _bytes(text: str, b64: bool) -> bytes:
    return pki._unb64(text) if b64 else text.encode()


def _guard(fn):
    try:
        return fn()
    except pki.PkiError as e:
        raise HTTPException(422, str(e))


def _log(request, user, conn, event, detail, sev="info"):
    audit.log(event, sev, detail[:200], actor(user), ip_of(request), conn=conn)


@router.get("/status")
def status(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    return pki.status(conn, user)


@router.get("/algorithms")
def algorithms(user=Depends(require("viewer"))):
    """The ciphers, key-derivation functions and ready-made choices for particular jobs."""
    return pki.catalogue()


@router.get("/ca.pem")
def ca_pem(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    return Response(pki.status(conn)["ca"]["pem"], media_type="application/x-pem-file", headers={"Content-Disposition": 'attachment; filename="aegis-root-ca.pem"'})


@router.get("/crl.pem")
def crl(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    return Response(pki.crl_pem(conn), media_type="application/x-pem-file", headers={"Content-Disposition": 'attachment; filename="aegis.crl.pem"'})


@router.get("/certs/{serial}.pem")
def cert_pem(serial: str, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    r = _guard(lambda: pki.get(conn, serial))
    return Response(r["pem"], media_type="application/x-pem-file", headers={"Content-Disposition": f'attachment; filename="{r["serial"][:12]}.pem"'})


class IssueIn(BaseModel):
    password: str = Field(default="", max_length=128)
    cn: str = Field(min_length=2, max_length=64, pattern=r"^[A-Za-z0-9 ._@:-]+$")
    usage: str = Field(max_length=16)
    algo: str = Field(default="p256", max_length=10)
    days: int = Field(default=365, ge=1, le=825)
    san: list[str] = Field(default_factory=list, max_length=10)
    shared: bool = False  # let other analysts sign and decrypt with it; by default only the issuer and administrators can


@router.post("/certs")
def issue(body: IssueIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    _reauth(conn, user, body.password)
    out = _guard(lambda: pki.issue(conn, body.cn.strip(), body.usage, body.algo, body.days, [s[:100] for s in body.san], user["id"], body.shared))
    _log(request, user, conn, "pki.issued", f"{body.cn} ({body.usage}, {body.algo}) serial {out['cert']['serial'][:12]}")
    return out


class CsrIn(BaseModel):
    password: str = Field(default="", max_length=128)
    csr: str = Field(max_length=20_000)
    usage: str = Field(default="tls", max_length=16)
    days: int = Field(default=365, ge=1, le=825)


@router.post("/csr")
def from_csr(body: CsrIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    _reauth(conn, user, body.password)
    out = _guard(lambda: pki.sign_csr(conn, body.csr, body.usage, body.days))
    _log(request, user, conn, "pki.issued_from_csr", f"{out['cert']['cn']} serial {out['cert']['serial'][:12]}")
    return out


class RevokeIn(BaseModel):
    password: str = Field(default="", max_length=128)
    reason: str = Field(default="", max_length=120)


@router.post("/certs/{serial}/revoke")
def revoke(serial: str, body: RevokeIn, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    _reauth(conn, user, body.password)
    out = _guard(lambda: pki.revoke(conn, serial, body.reason))
    _log(request, user, conn, "pki.revoked", f"{out['cn']} serial {serial[:12]}: {body.reason or 'no reason'}", "medium")
    return out


class CheckIn(BaseModel):
    certificate: str = Field(max_length=20_000)
    need: str | None = Field(default=None, max_length=12)


@router.post("/check")
def check(body: CheckIn, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    return _guard(lambda: pki.check_cert(conn, body.certificate, body.need))


class HashIn(BaseModel):
    data: str = Data
    b64: bool = False
    algo: str = Field(default="sha256", max_length=10)
    hmac_key: str = Field(default="", max_length=200)


@router.post("/hash")
def hash_(body: HashIn, user=Depends(require("analyst"))):
    d = _guard(lambda: _bytes(body.data, body.b64))
    trace: list = []
    hx = _guard(lambda: pki.digest(d, body.algo, body.hmac_key.encode() if body.hmac_key else None, trace))
    return {"algo": body.algo, "hex": hx, "bytes": len(d), "hmac": bool(body.hmac_key), "trace": trace}


class SignIn(BaseModel):
    serial: str = Field(max_length=64)
    data: str = Data
    b64: bool = False


@router.post("/sign")
def sign(body: SignIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    d = _guard(lambda: _bytes(body.data, body.b64))
    trace: list = []
    out = _guard(lambda: pki.sign(conn, body.serial, d, trace, user))
    out["trace"] = trace
    _log(request, user, conn, "pki.signed", f"{len(d)} bytes with {out['signer']} sha256 {out['sha256'][:16]}")
    return out


class VerifyIn(BaseModel):
    data: str = Data
    b64: bool = False
    signature: str = Field(max_length=4000)
    certificate: str = Field(max_length=20_000)


@router.post("/verify")
def verify(body: VerifyIn, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    d = _guard(lambda: _bytes(body.data, body.b64))
    trace: list = []
    out = _guard(lambda: pki.verify(conn, d, body.signature, body.certificate, trace))
    return {**out, "trace": trace}


class EncryptIn(BaseModel):
    mode: str = Field(pattern="^(password|certificate)$")
    data: str = Data
    b64: bool = False
    password: str = Field(default="", max_length=200)
    serial: str = Field(default="", max_length=64)
    alg: str = Field(default="aes-256-gcm", max_length=24)
    kdf: str = Field(default="scrypt", max_length=12)


@router.post("/encrypt")
def encrypt(body: EncryptIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    d = _guard(lambda: _bytes(body.data, body.b64))
    trace: list = []
    if body.mode == "password":
        env = _guard(lambda: pki.encrypt_password(d, body.password, body.alg, body.kdf, trace))
    else:
        r = _guard(lambda: pki.get(conn, body.serial))
        env = _guard(lambda: pki.encrypt_cert(conn, d, r["pem"], body.alg, trace))
    _log(request, user, conn, "pki.encrypted", f"{len(d)} bytes, {body.mode} mode, {body.alg}")
    return {"envelope": json.dumps(env), "bytes_in": len(d), "bytes_out": len(env["ct"]) * 3 // 4, "trace": trace}


class DecryptIn(BaseModel):
    envelope: str = Field(max_length=10_000_000)
    password: str = Field(default="", max_length=200)
    serial: str = Field(default="", max_length=64)
    as_b64: bool = False


@router.post("/decrypt")
def decrypt(body: DecryptIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    try:
        env = json.loads(body.envelope)
    except ValueError:
        raise HTTPException(422, "That is not a message this tool produced (it should be JSON).")
    if not isinstance(env, dict):
        raise HTTPException(422, "That is not a message this tool produced.")
    trace: list = []
    try:
        plain = pki.decrypt(conn, env, body.password, body.serial, trace, user)
    except pki.PkiError as e:
        _log(request, user, conn, "pki.decrypt_refused", str(e)[:120], "medium")
        # the steps taken before the refusal are the useful part, so they travel with the error
        return JSONResponse({"detail": str(e), "trace": trace}, status_code=422)
    _log(request, user, conn, "pki.decrypted", f"{len(plain)} bytes, {env.get('mode')} mode, {env.get('alg')}")
    if body.as_b64:
        return {"data": pki._b64(plain), "bytes": len(plain), "text": False, "trace": trace}
    try:
        return {"data": plain.decode(), "bytes": len(plain), "text": True, "trace": trace}
    except UnicodeDecodeError:
        return {"data": pki._b64(plain), "bytes": len(plain), "text": False, "trace": trace}
