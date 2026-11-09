"""Key management: what keys exist and how old they are, rotating them, and re-sealing data under the current key.

Three keys protect this installation:
  master    AES-256-GCM. Seals authenticator seeds, device and webhook secrets, the AI, SMTP and SSO settings, and every uploaded evidence file.
  signing   Ed25519. Signs audit exports, report packages and audit anchors. Public keys of retired signing keys are kept so old signatures verify.
  pepper    Mixed into every password before hashing. It cannot be rotated without every user resetting their password, and the inventory says so.

Rotating the master key switches `master.key` first and then re-seals everything. At every moment in between the system works, because the
old key stays readable in keys/ until nothing depends on it, so a rotation that is interrupted can simply be run again.
"""
import json
import os
import secrets
import time

from . import audit, config, crypto, db, uploads

HISTORY_KEY = "key_history"
POLICY_KEY = "key_policy_days"
DEFAULT_POLICY_DAYS = 365
SETTING_TARGETS = [("ai", "api_key", b"ai"), ("notify", "smtp_password", b"smtp"), ("sso", "client_secret", b"sso")] + [(f"intel_{p}", "api_key", b"intel") for p in ("virustotal", "abusech", "nvd", "abuseipdb", "otx")]


class KeyError_(Exception):
    """A key operation that cannot be done, with a reason fit to show to an administrator."""


def policy_days(conn) -> int:
    r = db.one(conn, "SELECT value FROM settings WHERE key=?", (POLICY_KEY,))
    try:
        return max(30, int(r["value"])) if r else DEFAULT_POLICY_DAYS
    except ValueError:
        return DEFAULT_POLICY_DAYS


def history(conn) -> list:
    r = db.one(conn, "SELECT value FROM settings WHERE key=?", (HISTORY_KEY,))
    try:
        return json.loads(r["value"]) if r else []
    except ValueError:
        return []


def _record(conn, key: str, action: str, by: str, detail: str) -> None:
    h = history(conn)
    h.insert(0, {"ts": time.time(), "key": key, "action": action, "by": by, "detail": detail})
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (HISTORY_KEY, json.dumps(h[:100])))
    conn.commit()


# ---------------------------------------------------------------------------------------------------------------------------- walking the data
def _walk(conn, visit) -> int:
    """Call visit(token, aad) for every sealed value in the database. If it returns a new token, store it. Returns how many were stored."""
    changed = 0
    for r in db.rows(conn, "SELECT id, totp_sealed FROM users WHERE totp_sealed IS NOT NULL AND totp_sealed != ''"):
        new = visit(r["totp_sealed"], f"totp:{r['id']}".encode())
        if new:
            conn.execute("UPDATE users SET totp_sealed=? WHERE id=?", (new, r["id"]))
            changed += 1
    for r in db.rows(conn, "SELECT id, secret_sealed FROM devices"):
        new = visit(r["secret_sealed"], r["id"].encode())
        if new:
            conn.execute("UPDATE devices SET secret_sealed=? WHERE id=?", (new, r["id"]))
            changed += 1
    for r in db.rows(conn, "SELECT id, secret FROM webhooks"):
        new = visit(r["secret"], b"webhook")
        if new:
            conn.execute("UPDATE webhooks SET secret=? WHERE id=?", (new, r["id"]))
            changed += 1
    for key, field, aad in SETTING_TARGETS:
        row = db.one(conn, "SELECT value FROM settings WHERE key=?", (key,))
        if not row:
            continue
        try:
            cfg = json.loads(row["value"])
        except ValueError:
            continue
        tok = cfg.get(field) if isinstance(cfg, dict) else None
        if tok:
            new = visit(tok, aad)
            if new:
                cfg[field] = new
                conn.execute("UPDATE settings SET value=? WHERE key=?", (json.dumps(cfg), key))
                changed += 1
    conn.commit()
    return changed


def _stored_files() -> list:
    d = config.UPLOAD_DIR
    return [f.name for f in d.iterdir() if f.is_file() and len(f.name) == 32 and all(c in "0123456789abcdef" for c in f.name)] if d.is_dir() else []


def usage(conn) -> dict:
    """How many sealed values and files each key id protects: {key id or 'legacy': count}."""
    counts: dict = {}

    def count(token, aad):
        k = crypto.sealed_with(token) or "legacy"
        counts[k] = counts.get(k, 0) + 1
        return None
    _walk(conn, count)
    for name in _stored_files():
        try:
            k = uploads.file_key_id(name) or "legacy"
        except OSError:
            continue
        counts[k] = counts.get(k, 0) + 1
    return counts


# ---------------------------------------------------------------------------------------------------------------------------- inventory
def _file_info(name: str):
    p = config.DATA_DIR / f"{name}.key"
    return p.stat().st_mtime if p.exists() else None


def inventory(conn) -> dict:
    now = time.time()
    days = policy_days(conn)
    ring = crypto._ring.get()
    counts = usage(conn)
    cur = ring.current
    legacy = counts.get("legacy", 0)

    def age(ts):
        return None if ts is None else int((now - ts) / 86400)

    def due(ts):
        return None if ts is None else days - int((now - ts) / 86400)

    m_env, s_env, p_env = (bool(os.environ.get(n)) for n in ("MASTER", "SIGNING", "PEPPER"))
    m_ts, s_ts, p_ts = (None if env else _file_info(n) for env, n in ((m_env, "master"), (s_env, "signing"), (p_env, "pepper")))
    retired = [{"id": k, "values": counts.get(k, 0), "removable": counts.get(k, 0) == 0} for k in ring.keys if k != cur]
    sign_hist = list(crypto._signing_ring.get().retired)
    items = [
        {"id": "master", "name": "Master key", "algorithm": "AES-256-GCM", "protects": "Authenticator seeds, device and webhook secrets, the AI, SMTP and SSO settings, and every uploaded evidence file.",
         "source": "environment" if m_env else "file", "fingerprint": cur, "created": m_ts, "age_days": age(m_ts), "due_in_days": due(m_ts), "rotatable": not m_env,
         "reason": "" if not m_env else "This key comes from the MASTER environment variable. Rotate it in your secret manager, put the old key in MASTER_PREVIOUS, then press Re-seal.",
         "under_current": counts.get(cur, 0), "not_under_current": sum(v for k, v in counts.items() if k != cur), "legacy": legacy, "retired": retired},
        {"id": "signing", "name": "Signing key", "algorithm": "Ed25519", "protects": "Signatures on audit exports, report packages and audit anchors. Old signatures keep verifying after a rotation.",
         "source": "environment" if s_env else "file", "fingerprint": crypto.key_fingerprint(), "created": s_ts, "age_days": age(s_ts), "due_in_days": due(s_ts), "rotatable": not s_env,
         "reason": "" if not s_env else "This key comes from the SIGNING environment variable. Rotate it in your secret manager.", "retired": [{"id": h["kid"], "retired": h["retired"]} for h in sign_hist]},
        {"id": "pepper", "name": "Password pepper", "algorithm": "HMAC-SHA-256 before bcrypt", "protects": "Every stored password hash, so a stolen user table cannot be attacked without this key as well.",
         "source": "environment" if p_env else "file", "fingerprint": crypto.sha256_hex(crypto.pepper())[:10], "created": p_ts, "age_days": age(p_ts), "due_in_days": None, "rotatable": False,
         "reason": "Changing the pepper would make every stored password hash unusable, so it can only be changed together with a reset of every user's password. Protect this key instead of rotating it."},
    ]
    return {"policy_days": days, "keys": items, "history": history(conn)[:30]}


def overdue(conn) -> list:
    """Names of keys past the rotation policy, for the self-check and the inbox."""
    return [k["name"] for k in inventory(conn)["keys"] if k["rotatable"] and k["due_in_days"] is not None and k["due_in_days"] < 0]


# ---------------------------------------------------------------------------------------------------------------------------- re-sealing
def reseal_all(conn, by: str = "system", record: bool = True) -> dict:
    """Re-seal every value and file that is not under the current master key. Safe to run again: it only touches what is left."""
    cur = crypto._ring.get().current
    failures: list = []

    def visit(token, aad):
        if crypto.sealed_with(token) == cur:
            return None
        try:
            return crypto.seal(crypto.unseal(token, aad), aad)
        except ValueError:
            failures.append("a sealed value that no key we hold can open")
            return None
    values = _walk(conn, visit)
    files = 0
    for name in _stored_files():
        try:
            if uploads.reseal(name):
                files += 1
        except (ValueError, OSError):
            failures.append(f"stored file {name[:8]}")
    left = sum(v for k, v in usage(conn).items() if k != cur)
    out = {"resealed_values": values, "resealed_files": files, "remaining": left, "failures": failures}
    if record and (values or files or failures):
        audit.log("admin.keys_resealed", "high" if failures else "medium", f"{values} values and {files} files re-sealed under {cur}; {left} left" + (f"; {len(failures)} failed" if failures else ""), by, conn=conn)
        _record(conn, "master", "re-sealed", by, f"{values} values, {files} files; {left} left")
    return out


# ---------------------------------------------------------------------------------------------------------------------------- rotation
def _write_key(path, data: bytes) -> None:
    tmp = path.with_suffix(path.suffix + ".new")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(tmp, path)  # atomic: a reader sees the old key or the new one, never half of one


def rotate_master(conn, by: str) -> dict:
    if os.environ.get("MASTER"):
        raise KeyError_("The master key comes from the MASTER environment variable. Rotate it in your secret manager, add the old key to MASTER_PREVIOUS, then use Re-seal.")
    ring = crypto._ring.get()
    old_id, old = ring.current, ring.keys[ring.current]
    (config.DATA_DIR / "keys").mkdir(parents=True, exist_ok=True)
    retired = config.DATA_DIR / "keys" / f"master.{old_id}.key"
    if not retired.exists():
        _write_key(retired, old)  # the old key is safe on disk before anything changes
    new = secrets.token_bytes(32)
    _write_key(config.DATA_DIR / "master.key", new)
    crypto.reload_keys()
    new_id = crypto.key_id(new)
    audit.log("admin.key_rotated", "high", f"master key {old_id} replaced by {new_id}", by, conn=conn)
    res = reseal_all(conn, by, record=False)
    _record(conn, "master", "rotated", by, f"{old_id} to {new_id}; {res['resealed_values']} values and {res['resealed_files']} files re-sealed" + (f"; {res['remaining']} still on an older key" if res["remaining"] else ""))
    return {"old": old_id, "new": new_id, **res}


def rotate_signing(conn, by: str) -> dict:
    if os.environ.get("SIGNING"):
        raise KeyError_("The signing key comes from the SIGNING environment variable. Rotate it in your secret manager.")
    ring = crypto._signing_ring.get()
    old_fp = crypto.key_fingerprint()
    hist = list(ring.retired)
    hist.append({"kid": old_fp, "pem": crypto.public_key_pem(), "retired": time.time()})
    crypto.KEYS_DIR.mkdir(parents=True, exist_ok=True)
    tmp = crypto.SIGNING_HISTORY.with_suffix(".tmp")
    tmp.write_text(json.dumps(hist, indent=2), encoding="utf-8")
    os.replace(tmp, crypto.SIGNING_HISTORY)  # the old public key is recorded before the private key is replaced
    _write_key(config.DATA_DIR / "signing.key", secrets.token_bytes(32))
    crypto.reload_keys()
    new_fp = crypto.key_fingerprint()
    audit.log("admin.key_rotated", "high", f"signing key {old_fp} replaced by {new_fp}", by, conn=conn)
    _record(conn, "signing", "rotated", by, f"{old_fp} to {new_fp}")
    return {"old": old_fp, "new": new_fp}


def remove_retired(conn, kid: str, by: str) -> None:
    """Delete a retired master key, but only when nothing is sealed with it any more."""
    cur = crypto._ring.get().current
    f = config.DATA_DIR / "keys" / f"master.{kid}.key"
    if kid == cur or not f.exists():
        raise KeyError_("That is not a retired key.")
    n = usage(conn).get(kid, 0)
    if n:
        raise KeyError_(f"{n} sealed value(s) or file(s) still use that key. Re-seal first.")
    f.unlink()
    crypto.reload_keys()
    audit.log("admin.key_removed", "high", f"retired master key {kid} deleted. Backups made before the rotation can no longer be read unless they carry it.", by, conn=conn)
    _record(conn, "master", "retired key deleted", by, kid)
