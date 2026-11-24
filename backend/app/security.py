"""Sessions, CSRF, RBAC, MFA and lockout."""
import hashlib
import hmac
import re
import secrets
import time

import pyotp
from fastapi import Depends, HTTPException, Request

from . import audit, config, crypto, db, mfa

COOKIE = "aegis_sid"
RANK = {"viewer": 1, "analyst": 2, "admin": 3}
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
COMMON = {"password", "password1", "password123", "qwerty123", "letmein123", "admin12345", "welcome123", "iloveyou123", "administrator", "changeme123", "passw0rd1234",
          "123456789012", "qwertyuiop12", "1q2w3e4r5t6y", "letmein12345", "welcome12345", "password1234", "password12345", "admin1234567", "aegis1234567", "qwerty123456"}
MIN_LENGTH = 12


def _in_breach(password: str) -> bool:
    """True when the password appears in a public breach list. Uses the k-anonymity range API: only the first 5 characters of the SHA-1 leave this server, never the password.
    Fails open (False) when the service cannot be reached, so an outage never blocks anyone."""
    import urllib.request

    h = hashlib.sha1(password.encode(), usedforsecurity=False).hexdigest().upper()
    try:
        req = urllib.request.Request(f"https://api.pwnedpasswords.com/range/{h[:5]}", headers={"Add-Padding": "true", "User-Agent": "aegis-password-check"})
        with urllib.request.urlopen(req, timeout=2.5) as r:  # noqa: S310 - fixed https URL
            body = r.read().decode("ascii", "ignore")
    except Exception:
        return False
    return any(line.split(":")[0] == h[5:] and int(line.split(":")[1] or 0) > 0 for line in body.splitlines() if ":" in line)


def password_problems(password: str, username: str = "") -> list:
    """Length and a blocklist, not character-class rules: a long passphrase is stronger and easier to remember than 'Tr0ub4dor&3'."""
    problems = []
    if len(password) < MIN_LENGTH:
        problems.append(f"at least {MIN_LENGTH} characters (a few words together work well)")
    if len(password) > 128:
        problems.append("at most 128 characters")
    if username and username.lower() in password.lower():
        problems.append("must not contain the username")
    low = password.lower()
    if low in COMMON or len(set(password)) <= 3 or low in "abcdefghijklmnopqrstuvwxyz0123456789" * 1 or re.fullmatch(r"(.{1,4})\1{2,}", password):
        problems.append("must not be a common or repeating password")
    if not problems and config.PWNED_CHECK and _in_breach(password):
        problems.append("must not be a password that has appeared in a known data breach (choose another)")
    return problems


def _hash(sid: str) -> str:
    return hashlib.sha256(sid.encode()).hexdigest()  # only hashes are stored: a DB leak yields no live sessions


def has_second_factor(conn, user) -> bool:
    """TOTP, a registered passkey (user-verified, so possession plus biometric/PIN), or an identity provider that did the sign-in."""
    if user["mfa_enabled"] or user.get("sso"):
        return True
    return conn.execute("SELECT 1 FROM passkeys WHERE user_id=? LIMIT 1", (user["id"],)).fetchone() is not None


def new_session(conn, user_id: int, pending: bool = False):
    sid, csrf, now = secrets.token_urlsafe(32), secrets.token_urlsafe(24), time.time()
    conn.execute("INSERT INTO sessions (sid_hash, user_id, csrf, created, last_seen, pending_mfa) VALUES (?,?,?,?,?,?)", (_hash(sid), user_id, csrf, now, now, int(pending)))
    conn.commit()
    return sid, csrf


def set_cookie(response, sid: str):
    response.set_cookie(COOKIE, sid, httponly=True, samesite="strict", secure=config.SECURE_COOKIES, path="/")


def end_session(conn, request: Request):
    sid = request.cookies.get(COOKIE)
    if sid:
        conn.execute("DELETE FROM sessions WHERE sid_hash=?", (_hash(sid),))
        conn.commit()


def load_session(conn, request: Request):
    sid = request.cookies.get(COOKIE)
    if not sid:
        return None
    row = db.one(conn, "SELECT * FROM sessions WHERE sid_hash=?", (_hash(sid),))
    if not row:
        return None
    now = time.time()
    if now - row["last_seen"] > config.SESSION_IDLE or now - row["created"] > config.SESSION_ABSOLUTE:
        conn.execute("DELETE FROM sessions WHERE sid_hash=?", (row["sid_hash"],))
        conn.commit()
        return None
    conn.execute("UPDATE sessions SET last_seen=?, ip=?, ua=? WHERE sid_hash=?", (now, ip_of(request), request.headers.get("user-agent", "")[:200], row["sid_hash"]))
    conn.commit()
    return row


def ip_of(request: Request) -> str:
    return request.client.host if request.client else "?"


def actor(user) -> str:
    return f"user:{user['id']}"


def require(min_role: str = "viewer"):
    """Dependency: valid full session + CSRF on writes + minimum role (+ MFA enrolled for admins)."""

    def dep(request: Request, conn=Depends(db.get_conn)):
        auth = request.headers.get("authorization", "")
        if auth[:11] == "Bearer aeg_":  # API token: no cookie, so no CSRF risk; the role is capped to the token's scope and never admin
            from . import services

            tuser = services.authenticate(conn, auth[7:].strip(), ip_of(request))
            if not tuser:
                raise HTTPException(401, "Invalid or expired API token")
            if RANK[tuser["role"]] < RANK[min_role]:
                audit.log("access.denied", "medium", f"token {request.method} {request.url.path} needs {min_role}", actor(tuser), ip_of(request))
                raise HTTPException(403, "This token does not allow that action.")
            return tuser
        sess = load_session(conn, request)
        if not sess or sess["pending_mfa"]:
            raise HTTPException(401, "Not authenticated")
        expire_roles(conn)
        user = db.one(conn, "SELECT * FROM users WHERE id=? AND deleted IS NULL", (sess["user_id"],))
        if not user:
            raise HTTPException(401, "Not authenticated")
        if is_disabled(user):
            conn.execute("DELETE FROM sessions WHERE user_id=?", (user["id"],))
            conn.commit()
            raise HTTPException(401, "Not authenticated")
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            token = request.headers.get("x-csrf-token", "")
            if not token or not hmac.compare_digest(token, sess["csrf"]) or request.headers.get("x-requested-with") != "aegis":
                audit.log("access.csrf_failed", "medium", f"{request.method} {request.url.path}", actor(user), ip_of(request))
                raise HTTPException(403, "Security token missing or invalid. Reload and try again.")
        if RANK[user["role"]] < RANK[min_role]:
            audit.log("access.denied", "medium", f"{request.method} {request.url.path} needs {min_role}", actor(user), ip_of(request))
            raise HTTPException(403, "You do not have permission for this action.")
        if user["must_change"] and not request.url.path.startswith("/api/auth/"):
            raise HTTPException(403, "password_change_required")
        if not request.url.path.startswith("/api/auth/") and not mfa.meets_policy(conn, user):
            raise HTTPException(403, "mfa_setup_required")
        user["csrf"] = sess["csrf"]
        user["session_created"] = sess["created"]
        return user

    return dep


# ------------------------------------------------------------------ passwords / MFA
def expire_roles(conn) -> int:
    """Put back the role of anyone whose time-limited role has ended. Cheap: a single indexed-free query that normally returns nothing."""
    due = conn.execute("SELECT id, base_role, role FROM users WHERE role_until > 0 AND role_until <= ?", (time.time(),)).fetchall()
    for u in due:
        conn.execute("UPDATE users SET role=?, base_role='', role_until=0 WHERE id=?", (u["base_role"] or "viewer", u["id"]))
        audit.log("admin.temp_role_ended", "medium", f"user:{u['id']} {u['role']} -> {u['base_role'] or 'viewer'}", "system", "-", conn=conn)
    if due:
        conn.commit()
    return len(due)


def is_disabled(user) -> bool:
    """Switched off by an administrator (and not yet due back), or past its end date."""
    now = time.time()
    if user.get("expires") and now >= user["expires"]:
        return True
    return bool(user.get("disabled")) and not (user.get("disabled_until") and now >= user["disabled_until"])


def check_password(conn, user, password: str, ip: str = "-") -> str:
    """'ok' | 'bad' | 'locked'. Applies lockout and keeps timing uniform."""
    if user is None:
        crypto.dummy_verify(password)
        audit.log("auth.login_failed", "low", "unknown user", "anonymous", ip, conn=conn)
        return "bad"
    if user["locked_until"] > time.time() or is_disabled(user):
        crypto.dummy_verify(password)
        return "locked"
    if crypto.verify_password(password, user["pw_hash"]):
        if user["failed"]:
            conn.execute("UPDATE users SET failed=0 WHERE id=?", (user["id"],))
            conn.commit()
        return "ok"
    failed = user["failed"] + 1
    if failed >= config.MAX_FAILS:
        conn.execute("UPDATE users SET failed=0, locked_until=? WHERE id=?", (time.time() + config.LOCK_SECONDS, user["id"]))
        audit.log("auth.account_locked", "high", f"{failed} failed attempts", actor(user), ip, conn=conn)
        mfa.notify_user(conn, user, "account_locked", {"ip": ip, "minutes": config.LOCK_SECONDS // 60, "url": config.PUBLIC_URL})
    else:
        conn.execute("UPDATE users SET failed=? WHERE id=?", (failed, user["id"]))
        audit.log("auth.login_failed", "medium", f"attempt {failed}", actor(user), ip, conn=conn)
    conn.commit()
    return "bad"


def generate_backup_codes(conn, user_id: int, n: int = 10) -> list:
    """One-time recovery codes for a lost authenticator. Only HMAC hashes are stored; plaintext is shown once."""
    conn.execute("DELETE FROM backup_codes WHERE user_id=?", (user_id,))
    codes = []
    for _ in range(n):
        raw = secrets.token_hex(5)
        codes.append(f"{raw[:5]}-{raw[5:]}")
    conn.executemany("INSERT INTO backup_codes (user_id, code_hash) VALUES (?,?)", [(user_id, crypto.hmac_hex(crypto.pepper(), c.encode())) for c in codes])
    conn.commit()
    return codes


BACKUP_RE = re.compile(r"^[0-9a-f]{5}-[0-9a-f]{5}$")


def use_backup_code(conn, user_id: int, code: str) -> bool:
    code = (code or "").strip().lower()
    if not BACKUP_RE.match(code):
        return False
    row = conn.execute("SELECT id FROM backup_codes WHERE user_id=? AND used=0 AND code_hash=?", (user_id, crypto.hmac_hex(crypto.pepper(), code.encode()))).fetchone()
    if not row:
        return False
    conn.execute("UPDATE backup_codes SET used=1 WHERE id=?", (row["id"],))
    conn.commit()
    return True


def totp_secret(user) -> str:
    return crypto.unseal(user["totp_sealed"], f"totp:{user['id']}".encode()).decode()


def verify_totp(conn, user, code: str) -> bool:
    if not re.fullmatch(r"\d{6}", code or "") or not user["totp_sealed"]:
        return False
    totp, current = pyotp.TOTP(totp_secret(user)), int(time.time() // 30)
    for step in (current - 1, current, current + 1):
        # a step <= last_totp_step was already used: blocks replay of a sniffed code
        if hmac.compare_digest(totp.at(step * 30), code) and step > user["last_totp_step"]:
            conn.execute("UPDATE users SET last_totp_step=? WHERE id=?", (step, user["id"]))
            conn.commit()
            return True
    return False
