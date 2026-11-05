"""Encrypted full backups: database, uploaded files and key files in one passphrase-protected archive, and a verified restore.

Format: b"AEGISBK1" + 16-byte salt + 12-byte nonce + AES-256-GCM(zip). The key is scrypt(passphrase, salt). The header is authenticated,
so a changed salt or version fails the same way a wrong passphrase does. Inside the zip, manifest.json lists the SHA-256 of every member and
restore checks them before touching anything. The passphrase is never stored: lose it and the backup cannot be opened.

Scope, honestly: SQLite installs only (PostgreSQL has pg_dump), and the archive is built in memory, so it is meant for the small installs this
application targets (the cap is SECUREAPP_MAX_RESTORE_MB, 300 by default).
"""
import hashlib
import io
import json
import os
import re
import secrets
import shutil
import sqlite3
import tempfile
import time
import zipfile
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import config, crypto

MAGIC = b"AEGISBK1"
KEY_NAMES = ("master", "pepper", "signing")
MIN_PASSPHRASE = 12
REQUIRED_TABLES = {"users", "audit", "settings", "org"}


class BackupError(ValueError):
    pass


def _derive(passphrase: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1).derive(passphrase.encode())


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def check_passphrase(passphrase: str) -> None:
    if len(passphrase) < MIN_PASSPHRASE:
        raise BackupError(f"Use a passphrase of at least {MIN_PASSPHRASE} characters.")


def file_keys() -> list:
    """Keys that live in files here (a key supplied through an environment variable is deliberately never put in a backup)."""
    return [n for n in KEY_NAMES if not os.environ.get(n.upper()) and (config.DATA_DIR / f"{n}.key").exists()]


def create(conn, passphrase: str) -> tuple:
    """Returns (encrypted bytes, manifest)."""
    check_passphrase(passphrase)
    members = {}
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp) / "aegis.db"
        out = sqlite3.connect(dest)
        conn.backup(out)  # SQLite online backup: a consistent snapshot while the application keeps running
        out.close()
        members["database.sqlite"] = dest.read_bytes()
    n_files = 0
    if config.UPLOAD_DIR.exists():
        for f in sorted(config.UPLOAD_DIR.iterdir()):
            if f.is_file() and re.fullmatch(r"[0-9a-f]{32}", f.name):  # already encrypted at rest; skip temp files
                members[f"uploads/{f.name}"] = f.read_bytes()
                n_files += 1
    keys = file_keys()
    for k in keys:
        members[f"keys/{k}.key"] = (config.DATA_DIR / f"{k}.key").read_bytes()
    # Keys that were rotated out are still needed to read anything sealed before the rotation, and the public keys of retired signing keys
    # are needed to verify older signatures. They go in the backup with the current keys.
    kdir = config.DATA_DIR / "keys"
    if kdir.is_dir():
        for f in kdir.iterdir():
            if f.is_file() and (re.fullmatch(r"master\.[0-9a-f]{10}\.key", f.name) or f.name == "signing-history.json"):
                members[f"keys/retired/{f.name}"] = f.read_bytes()
    manifest = {"format": 1, "created": time.time(), "app": "aegis", "backend": "sqlite", "uploads": n_files, "keys": keys,
                "sha256": {name: _sha(data) for name, data in members.items()}}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", json.dumps(manifest, sort_keys=True))
        for name, data in members.items():
            z.writestr(name, data)
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    header = MAGIC + salt
    blob = header + nonce + AESGCM(_derive(passphrase, salt)).encrypt(nonce, buf.getvalue(), header)
    return blob, manifest


def open_archive(blob: bytes, passphrase: str) -> tuple:
    """Decrypt and fully verify an archive. Returns (manifest, {member name: bytes}). Nothing is applied here."""
    if len(blob) < len(MAGIC) + 16 + 12 + 16 or not blob.startswith(MAGIC):
        raise BackupError("This is not an Aegis backup file.")
    header = blob[:len(MAGIC) + 16]
    nonce = blob[len(header):len(header) + 12]
    try:
        raw = AESGCM(_derive(passphrase, header[len(MAGIC):])).decrypt(nonce, blob[len(header) + 12:], header)
    except InvalidTag:
        raise BackupError("Wrong passphrase, or the file is damaged.") from None
    try:
        z = zipfile.ZipFile(io.BytesIO(raw))
        names = z.namelist()
        if sum(i.file_size for i in z.infolist()) > config.MAX_RESTORE * 2:
            raise BackupError("The archive expands to an unreasonable size.")
        manifest = json.loads(z.read("manifest.json"))
        members = {}
        for name in names:
            if name == "manifest.json":
                continue
            ok = name == "database.sqlite" or re.fullmatch(r"uploads/[0-9a-f]{32}", name) or re.fullmatch(r"keys/(master|pepper|signing)\.key", name) or re.fullmatch(r"keys/retired/(master\.[0-9a-f]{10}\.key|signing-history\.json)", name)
            if not ok:
                raise BackupError(f"The archive contains an unexpected entry ({name[:40]}).")
            members[name] = z.read(name)
    except (zipfile.BadZipFile, KeyError, ValueError) as e:
        if isinstance(e, BackupError):
            raise
        raise BackupError("The archive is damaged.") from None
    if manifest.get("app") != "aegis" or manifest.get("format") != 1:
        raise BackupError("This backup was made by an incompatible version.")
    if manifest.get("backend") != "sqlite":
        raise BackupError("This backup is not from a SQLite install.")
    expected = manifest.get("sha256", {})
    if set(expected) != set(members) or any(_sha(data) != expected[name] for name, data in members.items()):
        raise BackupError("The archive's contents do not match its checksums.")
    if "database.sqlite" not in members:
        raise BackupError("The archive has no database.")
    return manifest, members


def inspect_database(data: bytes) -> dict:
    """Open the database inside the archive read-only and check it is a sound Aegis database. Returns a few counts for the confirmation screen."""
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "check.db"
        p.write_bytes(data)
        c = sqlite3.connect(p)
        try:
            if c.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise BackupError("The database inside the backup failed its integrity check.")
            tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if not REQUIRED_TABLES <= tables:
                raise BackupError("The database inside the backup is not an Aegis database.")
            n = lambda sql: c.execute(sql).fetchone()[0]
            return {"users": n("SELECT COUNT(*) FROM users"), "audit_entries": n("SELECT COUNT(*) FROM audit"), "incidents": n("SELECT COUNT(*) FROM incidents"),
                    "newest_audit": c.execute("SELECT ts FROM audit ORDER BY id DESC LIMIT 1").fetchone()}
        except sqlite3.DatabaseError as e:
            raise BackupError("The database inside the backup could not be read.") from e
        finally:
            c.close()


def apply(conn, manifest: dict, members: dict) -> dict:
    """Replace the live database, uploads and key files with the archive's. The current database and uploads are kept aside first."""
    stamp = time.strftime("%Y%m%d-%H%M%S")
    aside = config.DATA_DIR / f"before-restore-{stamp}"
    aside.mkdir(parents=True, exist_ok=True)
    old = sqlite3.connect(aside / "aegis.db")
    conn.backup(old)
    old.close()
    if config.UPLOAD_DIR.exists():
        shutil.move(str(config.UPLOAD_DIR), str(aside / "uploads"))
    config.UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    for name, data in members.items():
        if name.startswith("uploads/"):
            (config.UPLOAD_DIR / name.split("/", 1)[1]).write_bytes(data)
    restored_keys = []
    for name, data in members.items():
        if name.startswith("keys/retired/"):
            kd = config.DATA_DIR / "keys"
            kd.mkdir(parents=True, exist_ok=True)
            target = kd / name.rsplit("/", 1)[1]
            if target.name == "signing-history.json" and target.exists():  # keep every retired public key from both sides
                try:
                    have = {h["kid"]: h for h in json.loads(target.read_text(encoding="utf-8"))}
                    have.update({h["kid"]: h for h in json.loads(data)})
                    data = json.dumps(list(have.values()), indent=2).encode()
                except (ValueError, KeyError):
                    pass
            tmp = target.with_suffix(".tmp")
            tmp.write_bytes(data)
            os.replace(tmp, target)
            continue
        if name.startswith("keys/"):
            k = name[5:-4]
            if os.environ.get(k.upper()):
                continue  # this install takes that key from the environment; the backup's copy is not used
            target = config.DATA_DIR / f"{k}.key"
            if target.exists():
                shutil.copy2(target, aside / f"{k}.key")
            tmp = target.with_suffix(".tmp")
            tmp.write_bytes(data)
            os.replace(tmp, target)
            restored_keys.append(k)
    crypto.reload_keys()
    with tempfile.TemporaryDirectory() as tmp:
        src_path = Path(tmp) / "restore.db"
        src_path.write_bytes(members["database.sqlite"])
        src = sqlite3.connect(src_path)
        try:
            src.backup(conn)  # overwrite the live database in place
        finally:
            src.close()
    return {"kept_aside": str(aside), "keys_restored": restored_keys, "uploads": sum(1 for n in members if n.startswith("uploads/"))}
