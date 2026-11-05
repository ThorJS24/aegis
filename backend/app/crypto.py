"""Cryptographic building blocks: AES-256-GCM sealing, bcrypt+pepper passwords,
Ed25519 signatures, HMAC-SHA256."""
import base64
import hashlib
import hmac
import json
import os
import threading
import time
import secrets
from functools import lru_cache
from pathlib import Path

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


def key_id(key: bytes) -> str:
    """A short public name for a key (a hash of it, which reveals nothing about the key), so a sealed value can say which key sealed it."""
    return hashlib.sha256(key).hexdigest()[:10]


KEYS_DIR = DATA_DIR / "keys"  # keys that have been rotated out: still needed to read older data and older backups


class _MasterRing:
    """The current master key and every retired one. The current key is the file master.key (or the MASTER environment variable);
    retired keys live in keys/ (or in MASTER_PREVIOUS, comma separated). Workers notice a rotation by the file changing, so no restart is needed."""

    def __init__(self):
        self._lock = threading.Lock()
        self._stamp = None
        self.current = ""
        self.keys: dict[str, bytes] = {}

    def _stamp_now(self):
        def m(p: Path):
            try:
                return p.stat().st_mtime_ns
            except OSError:
                return 0
        return (os.environ.get("MASTER", ""), os.environ.get("MASTER_PREVIOUS", ""), m(DATA_DIR / "master.key"), m(KEYS_DIR))

    def _load(self):
        keys: dict[str, bytes] = {}
        env = os.environ.get("MASTER")
        cur = bytes.fromhex(env) if env else _key("master")
        keys[key_id(cur)] = cur
        for h in [x.strip() for x in os.environ.get("MASTER_PREVIOUS", "").split(",") if x.strip()]:
            k = bytes.fromhex(h)
            keys.setdefault(key_id(k), k)
        if KEYS_DIR.exists():
            for f in KEYS_DIR.glob("master.*.key"):
                try:
                    k = f.read_bytes()
                except OSError:
                    continue
                if len(k) == 32:
                    keys.setdefault(key_id(k), k)
        self.current, self.keys = key_id(cur), keys

    def get(self) -> "_MasterRing":
        stamp = self._stamp_now()
        if stamp != self._stamp:
            with self._lock:
                if stamp != self._stamp:
                    self._load()
                    self._stamp = self._stamp_now()
        return self

    def reload(self):
        with self._lock:
            self._stamp = None
        return self.get()


_ring = _MasterRing()


def master_key() -> bytes:
    """The current master key."""
    r = _ring.get()
    return r.keys[r.current]


def master_keys() -> dict:
    """Every master key this install can still read with, current first: {key id: key}."""
    r = _ring.get()
    return {r.current: r.keys[r.current], **{k: v for k, v in r.keys.items() if k != r.current}}


def reload_keys() -> None:
    """Forget cached keys (after a restore or a rotation): they are read again on next use."""
    _ring.reload()
    pepper.cache_clear()
    _signing_ring.reload()


master_key.cache_clear = reload_keys  # the restore code calls this on the old lru_cache-style name


@lru_cache(maxsize=None)
def pepper() -> bytes:
    return _key("pepper")


def _pub_der(pub) -> bytes:
    return pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _pub_fp(pub) -> str:
    return hashlib.sha256(_pub_der(pub)).hexdigest()[:16]


SIGNING_HISTORY = KEYS_DIR / "signing-history.json"


class _SigningRing:
    """The current Ed25519 private key (signing.key) and the public keys of retired ones, so a signature made before a rotation still verifies."""

    def __init__(self):
        self._lock = threading.Lock()
        self._stamp = None
        self.private: Ed25519PrivateKey | None = None
        self.retired: list = []

    def _stamp_now(self):
        def m(p: Path):
            try:
                return p.stat().st_mtime_ns
            except OSError:
                return 0
        return (m(DATA_DIR / "signing.key"), m(SIGNING_HISTORY))

    def get(self) -> "_SigningRing":
        stamp = self._stamp_now()
        if self.private is None or stamp != self._stamp:
            with self._lock:
                if self.private is None or stamp != self._stamp:
                    self.private = Ed25519PrivateKey.from_private_bytes(_key("signing"))
                    try:
                        self.retired = json.loads(SIGNING_HISTORY.read_text(encoding="utf-8"))
                    except (OSError, ValueError):
                        self.retired = []
                    self._stamp = self._stamp_now()
        return self

    def reload(self):
        with self._lock:
            self._stamp = None
            self.private = None
        return self.get()


_signing_ring = _SigningRing()


def _signing_key() -> Ed25519PrivateKey:
    return _signing_ring.get().private


_signing_key.cache_clear = lambda: _signing_ring.reload()  # the restore code calls this on the old lru_cache-style name


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode()


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text.encode())


def seal(plaintext: bytes, aad: bytes = b"") -> str:
    """AES-256-GCM under the current master key. The result starts with the key's id and a dot, so rotation can tell which values still use an old key."""
    nonce = secrets.token_bytes(12)
    r = _ring.get()
    return r.current + "." + b64(nonce + AESGCM(r.keys[r.current]).encrypt(nonce, plaintext, aad))


def sealed_with(token: str) -> str | None:
    """Which key id sealed this value, or None for a value from before key ids existed."""
    head, dot, _ = token.partition(".")
    return head if dot and len(head) == 10 else None


def unseal(token: str, aad: bytes = b"") -> bytes:
    kid = sealed_with(token)
    body = token.split(".", 1)[1] if kid else token
    raw = unb64(body)
    r = _ring.get()
    order = [kid] if kid and kid in r.keys else list(master_keys())  # a value without an id could be from any key: try the current one first
    for k in order:
        try:
            return AESGCM(r.keys[k]).decrypt(raw[:12], raw[12:], aad)
        except InvalidTag:
            continue
    raise ValueError("sealed value failed authentication")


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
    ring = _signing_ring.get()
    try:
        sig = unb64(signature)
    except ValueError:
        return False
    keys = [ring.private.public_key()]
    for h in ring.retired:
        try:
            keys.append(serialization.load_pem_public_key(h["pem"].encode()))
        except (ValueError, KeyError):
            continue
    for k in keys:
        try:
            k.verify(sig, data)
            return True
        except (InvalidSignature, ValueError):
            continue
    return False


def public_key_pem() -> str:
    return _signing_key().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def key_fingerprint() -> str:
    return _pub_fp(_signing_key().public_key())


def hmac_hex(key: bytes, message: bytes) -> str:
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
