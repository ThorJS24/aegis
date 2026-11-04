"""Cryptographic building blocks: AES-256-GCM sealing, bcrypt+pepper passwords,
Ed25519 signatures, HMAC-SHA256."""
import base64
import hashlib
import hmac
import os
import time
import secrets
from functools import lru_cache

import bcrypt
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import DATA_DIR

ROUNDS = 12


def _key(name: str) -> bytes:
    env = os.environ.get(name.upper())
    if env:
        return bytes.fromhex(env)
    path = DATA_DIR / f"{name}.key"
    try:  # exclusive create: if several workers start together, exactly one writes the key and the rest read it
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(secrets.token_bytes(32))
    except FileExistsError:
        pass
    for _ in range(100):  # the winner may not have finished writing yet
        data = path.read_bytes()
        if len(data) == 32:
            return data
        time.sleep(0.05)
    raise RuntimeError(f"{path} is not a valid 32-byte key")


@lru_cache(maxsize=None)
def master_key() -> bytes:
    return _key("master")


@lru_cache(maxsize=None)
def pepper() -> bytes:
    return _key("pepper")


@lru_cache(maxsize=None)
def _signing_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(_key("signing"))


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode()


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text.encode())


def seal(plaintext: bytes, aad: bytes = b"") -> str:
    nonce = secrets.token_bytes(12)
    return b64(nonce + AESGCM(master_key()).encrypt(nonce, plaintext, aad))


def unseal(token: str, aad: bytes = b"") -> bytes:
    raw = unb64(token)
    try:
        return AESGCM(master_key()).decrypt(raw[:12], raw[12:], aad)
    except InvalidTag as exc:
        raise ValueError("sealed value failed authentication") from exc


def _prehash(password: str) -> bytes:
    return base64.b64encode(hmac.new(pepper(), password.encode(), hashlib.sha256).digest())


def hash_password(password: str) -> str:
    return bcrypt.hashpw(_prehash(password), bcrypt.gensalt(ROUNDS)).decode()


def verify_password(password: str, stored: str) -> bool:
    return bcrypt.checkpw(_prehash(password), stored.encode())


@lru_cache(maxsize=None)
def _dummy_hash() -> str:
    return hash_password("dummy-password-for-timing")


def dummy_verify(password: str) -> None:
    """Equalise timing for unknown users."""
    verify_password(password, _dummy_hash())


def sign(data: bytes) -> str:
    return b64(_signing_key().sign(data))


def verify(data: bytes, signature: str) -> bool:
    try:
        _signing_key().public_key().verify(unb64(signature), data)
        return True
    except (InvalidSignature, ValueError):
        return False


def public_key_pem() -> str:
    return _signing_key().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def key_fingerprint() -> str:
    der = _signing_key().public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()[:16]


def hmac_hex(key: bytes, message: bytes) -> str:
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
