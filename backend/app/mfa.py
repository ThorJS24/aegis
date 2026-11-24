"""Sign-in assurance beyond the authenticator app.

 - Policy: which methods are allowed, how strong each role's sign-in must be, and whether a device may be remembered.
 - E-mail codes: a six-digit code, stored only as a keyed hash, with an expiry, an attempt limit and a send limit.
 - Push approval with number matching: the sign-in screen shows a number, a device that is already signed in is asked to pick it from three,
   so a user cannot approve by reflex, and repeated refusals pause the method (MFA-fatigue protection).
 - Trusted devices and risk scoring: a remembered device skips the second step only while the sign-in still looks normal.
 - Recovery: a person with no usable method asks for help, and a different administrator approves with a one-time code.
"""
import hashlib
import ipaddress
import json
import random
import logging
import secrets
import threading
import time

from . import audit, config, crypto, db, mailtpl, notify, sms, smsfmt

STRENGTH = {"none": 0, "weak": 1, "strong": 2, "phishing_resistant": 3}
STRENGTH_LABEL = {0: "none", 1: "weak", 2: "strong", 3: "phishing-resistant"}
METHODS = {
    "passkey": {"label": "Passkey or security key", "strength": 3, "note": "Bound to this site, so a fake login page cannot collect it."},
    "totp": {"label": "Authenticator app", "strength": 2, "note": "A six-digit code that changes every 30 seconds."},
    "push": {"label": "Approve on a signed-in device", "strength": 2, "note": "Number matching: pick the number shown on the sign-in screen."},
    "sms": {"label": "Text message (phone number)", "strength": 1, "note": "A six-digit code sent to your phone. Numbers can be taken over by a SIM swap, so treat it as a fallback, not your only factor."},
    "email": {"label": "E-mail code", "strength": 1, "note": "Only as secure as the mailbox. Good as a fallback, weak as the only factor."},
    "sso": {"label": "Single sign-on", "strength": 2, "note": "Your identity provider did the sign-in and its own second step."},
}
DEFAULT_POLICY = {
    "min_strength": {"admin": "strong", "analyst": "strong", "viewer": "none"},
    "allowed": {"totp": True, "email": True, "sms": True, "push": True, "passkey": True},
    "remember_days": 0,      # 0 = never skip the second step; up to 30
    "risk_based": True,      # new device, new network, odd hour, recent failures, bad reputation
    "email_ttl_min": 10,
}
KEY = "mfa_policy"
EMAIL_TTL = 600
PUSH_TTL = 120
RECOVERY_TTL = 24 * 3600
LEVELS = ((40, "high"), (20, "medium"), (0, "low"))


log = logging.getLogger("aegis.mfa")


class MfaError(Exception):
    def __init__(self, message: str, status: int = 422):
        super().__init__(message)
        self.status = status


# ------------------------------------------------------------------ policy
def policy(conn) -> dict:
    row = conn.execute("SELECT value FROM settings WHERE key=?", (KEY,)).fetchone()
    saved = json.loads(row["value"]) if row else {}
    p = json.loads(json.dumps(DEFAULT_POLICY))
    for k in ("remember_days", "risk_based", "email_ttl_min"):
        if k in saved:
            p[k] = saved[k]
    p["min_strength"].update({r: v for r, v in (saved.get("min_strength") or {}).items() if v in STRENGTH})
    p["allowed"].update({m: bool(v) for m, v in (saved.get("allowed") or {}).items() if m in p["allowed"]})
    return p


def save_policy(conn, data: dict) -> dict:
    cur = policy(conn)
    new = json.loads(json.dumps(cur))
    for role, v in (data.get("min_strength") or {}).items():
        if role not in new["min_strength"] or v not in STRENGTH:
            raise MfaError("Unknown role or strength.")
        new["min_strength"][role] = v
    for m, v in (data.get("allowed") or {}).items():
        if m not in new["allowed"]:
            raise MfaError("Unknown method.")
        new["allowed"][m] = bool(v)
    if "remember_days" in data:
        if not 0 <= int(data["remember_days"]) <= 30:
            raise MfaError("Remember a device for 0 to 30 days.")
        new["remember_days"] = int(data["remember_days"])
    if "risk_based" in data:
        new["risk_based"] = bool(data["risk_based"])
    if "email_ttl_min" in data:
        if not 3 <= int(data["email_ttl_min"]) <= 30:
            raise MfaError("E-mail codes can last 3 to 30 minutes.")
        new["email_ttl_min"] = int(data["email_ttl_min"])
    # a policy that no one can satisfy would lock everyone out, so every required level must be reachable with the allowed methods
    best = max([METHODS[m]["strength"] for m, ok in new["allowed"].items() if ok] or [0])
    for role, lvl in new["min_strength"].items():
        if STRENGTH[lvl] > best:
            raise MfaError(f"The {role} role would need {lvl.replace('_', '-')} sign-in, but no allowed method is that strong. Allow one that is, or lower the requirement.")
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?,?)", (KEY, json.dumps(new)))
    conn.commit()
    return new


def enrolled(conn, user) -> list[str]:
    out = []
    if user["mfa_enabled"]:
        out.append("totp")
    if conn.execute("SELECT 1 FROM passkeys WHERE user_id=? LIMIT 1", (user["id"],)).fetchone():
        out.append("passkey")
    if user.get("email_verified") and user.get("email_mfa") and user.get("email"):
        out.append("email")
    if user.get("phone_verified") and user.get("sms_mfa") and user.get("mfa_phone"):
        out.append("sms")
    if user.get("push_enabled"):
        out.append("push")
    if user.get("sso"):
        out.append("sso")
    return out


def usable(pol: dict, methods: list[str]) -> list[str]:
    return [m for m in methods if m == "sso" or pol["allowed"].get(m, True)]


def strength(conn, user, pol: dict | None = None) -> int:
    pol = pol or policy(conn)
    return max([METHODS[m]["strength"] for m in usable(pol, enrolled(conn, user))] or [0])


def required(pol: dict, role: str) -> int:
    return STRENGTH[pol["min_strength"].get(role, "none")]


def meets_policy(conn, user, pol: dict | None = None) -> bool:
    pol = pol or policy(conn)
    return strength(conn, user, pol) >= required(pol, user["role"])


# ------------------------------------------------------------------ helpers
def _now() -> float:
    return time.time()


def _hash(cid: str, code: str) -> str:
    return crypto.hmac_hex(crypto.pepper(), f"{cid}:{code}".encode())


def net_of(ip: str) -> str:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if a.version == 4:
        return ".".join(ip.split(".")[:3]) + ".0/24"
    return str(ipaddress.ip_network(f"{ip}/48", strict=False))


def device_name(ua: str) -> str:
    u = (ua or "").lower()
    browser = "Edge" if "edg/" in u else "Firefox" if "firefox" in u else "Chrome" if "chrome" in u else "Safari" if "safari" in u else "A browser"
    os_ = "Windows" if "windows" in u else "Android" if "android" in u else "iPhone or iPad" if ("iphone" in u or "ipad" in u) else "macOS" if "mac os" in u else "Linux" if "linux" in u else "an unknown system"
    return f"{browser} on {os_}"


def mask(addr: str) -> str:
    local, _, dom = addr.partition("@")
    return (local[:1] + "***@" + dom) if local else addr


def smtp_ready(conn) -> bool:
    c = notify.load(conn)
    return bool(c["smtp_host"] and (c["smtp_from"] or c["smtp_user"]))


def _actor(user) -> str:
    return f"user:{user['id']}"


def notify_user(conn, user, kind: str, ctx: dict) -> None:
    """Tell a person, by e-mail, about something that happened to their account. Does nothing without a confirmed address and a mail server, and never delays or fails the action itself."""
    if not (user.get("email") and user.get("email_verified") and smtp_ready(conn)):
        return
    cfg, to, name, tz = notify.load(conn), user["email"], user["username"], user.get("timezone", "")

    def go():
        try:
            subject, text, html = mailtpl.render(kind, {"user": name, "ts": _now(), "device": device_name(ctx.get("ua", "")), "tz": tz, **ctx})
            notify.send_mail(cfg, [to], subject, text, html=html)
        except Exception as e:
            log.warning("could not send %s notice: %s", kind, type(e).__name__)
    threading.Thread(target=go, daemon=True, name="user-notice").start()


# ------------------------------------------------------------------ e-mail codes
def send_code(conn, user, kind: str, sid_hash: str, ctx: dict) -> dict:
    """Make a six-digit code, store only its hash, and e-mail it. kind: 'email' (a sign-in step) or 'verify_email' (proving an address)."""
    if not user.get("email"):
        raise MfaError("There is no e-mail address on this account yet. Add one under Settings, Account.", 409)
    if kind == "email" and not (user.get("email_verified") and user.get("email_mfa")):
        raise MfaError("E-mail codes are not turned on for this account.", 409)
    if not smtp_ready(conn):
        raise MfaError("E-mail is not set up on this server. An administrator adds a mail server under Settings, Notifications.", 409)
    now = _now()
    recent = conn.execute("SELECT created FROM mfa_challenges WHERE user_id=? AND kind IN ('email','verify_email') AND created > ? ORDER BY created DESC", (user["id"], now - 900)).fetchall()
    same = [r for r in conn.execute("SELECT created FROM mfa_challenges WHERE user_id=? AND kind=? AND created > ? ORDER BY created DESC", (user["id"], kind, now - 60)).fetchall()]
    if same and now - same[0]["created"] < 30:  # the pause is per kind: confirming an address must not delay the first sign-in code
        raise MfaError(f"A code was just sent. Wait {int(30 - (now - same[0]['created'])) + 1} seconds before asking for another.", 429)
    if len(recent) >= 5:
        raise MfaError("Too many codes were requested in the last 15 minutes. Wait a while, or use another method.", 429)
    pol = policy(conn)
    ttl = (pol["email_ttl_min"] if kind == "email" else 15) * 60
    conn.execute("UPDATE mfa_challenges SET status='expired' WHERE user_id=? AND kind=? AND status='pending'", (user["id"], kind))
    cid, code = secrets.token_urlsafe(12), f"{secrets.randbelow(10 ** 6):06d}"
    conn.execute("INSERT INTO mfa_challenges (id, user_id, kind, sid_hash, secret, status, created, expires, ip, ua) VALUES (?,?,?,?,?,'pending',?,?,?,?)",
                 (cid, user["id"], kind, sid_hash, _hash(cid, code), now, now + ttl, ctx.get("ip", ""), ctx.get("ua", "")))
    conn.commit()
    tpl = "login_code" if kind == "email" else "verify_email"
    subject, text, html = mailtpl.render(tpl, {"user": user["username"], "code": code, "minutes": ttl // 60, "ip": ctx.get("ip"), "device": device_name(ctx.get("ua", "")), "ts": now,
                                              "reasons": ctx.get("reasons") or [], "url": ctx.get("url", ""), "tz": user.get("timezone", "")})
    try:
        notify.send_mail(notify.load(conn), [user["email"]], subject, text, html=html)
    except Exception as e:  # report the reason, never the SMTP password
        conn.execute("UPDATE mfa_challenges SET status='expired' WHERE id=?", (cid,))
        conn.commit()
        audit.log("auth.email_code_failed", "medium", f"could not send: {type(e).__name__}", _actor(user), ctx.get("ip", "-"), conn=conn)
        raise MfaError(f"The mail server refused the message ({type(e).__name__}). Check the SMTP settings under Notifications.", 502)
    audit.log("auth.email_code_sent", "info", f"{kind} code sent to {mask(user['email'])}", _actor(user), ctx.get("ip", "-"), conn=conn)
    return {"sent_to": mask(user["email"]), "expires_in": ttl, "resend_after": 30}


def check_code(conn, user, kind: str, code: str, sid_hash: str | None = None) -> bool:
    code = (code or "").strip()
    q, args = "SELECT * FROM mfa_challenges WHERE user_id=? AND kind=? AND status='pending'", [user["id"], kind]
    if sid_hash is not None:
        q += " AND sid_hash=?"
        args.append(sid_hash)
    row = conn.execute(q + " ORDER BY created DESC LIMIT 1", args).fetchone()
    if not row:
        return False
    if row["expires"] < _now():
        conn.execute("UPDATE mfa_challenges SET status='expired' WHERE id=?", (row["id"],))
        conn.commit()
        return False
    attempts = row["attempts"] + 1
    if attempts > 5:
        conn.execute("UPDATE mfa_challenges SET status='expired' WHERE id=?", (row["id"],))
        conn.commit()
        return False
    conn.execute("UPDATE mfa_challenges SET attempts=? WHERE id=?", (attempts, row["id"]))
    ok = len(code) == 6 and code.isdigit() and secrets.compare_digest(_hash(row["id"], code), row["secret"])
    if ok:
        conn.execute("UPDATE mfa_challenges SET status='used' WHERE id=?", (row["id"],))
    conn.commit()
    return ok


# ------------------------------------------------------------------ phone codes
SMS_TTL = 5 * 60  # a phone code is short-lived: five minutes, one use


def send_sms_code(conn, user, kind: str, sid_hash: str, ctx: dict) -> dict:
    """The same six-digit code as the e-mail one (hash stored, five tries, short life, limited asking), delivered to a phone by whichever route the administrator chose.
    kind: 'sms' (a sign-in step) or 'verify_phone' (proving the number belongs to this person)."""
    if not user.get("mfa_phone"):
        raise MfaError("There is no phone number on this account yet. Add one under Settings, Sign-in methods.", 409)
    if kind == "sms" and not (user.get("phone_verified") and user.get("sms_mfa")):
        raise MfaError("Phone codes are not turned on for this account.", 409)
    cfg = sms.load(conn)
    if not sms.ready(cfg):
        raise MfaError("Phone codes are not set up on this server. An administrator chooses a delivery route under Settings, Sign-in policy.", 409)
    now = _now()
    recent = conn.execute("SELECT created FROM mfa_challenges WHERE user_id=? AND kind IN ('sms','verify_phone') AND created > ?", (user["id"], now - 900)).fetchall()
    same = conn.execute("SELECT created FROM mfa_challenges WHERE user_id=? AND kind=? AND created > ? ORDER BY created DESC", (user["id"], kind, now - 60)).fetchall()
    if same and now - same[0]["created"] < 30:
        raise MfaError(f"A code was just sent. Wait {int(30 - (now - same[0]['created'])) + 1} seconds before asking for another.", 429)
    if len(recent) >= 5:
        raise MfaError("Too many codes were requested in the last 15 minutes. Wait a while, or use another method.", 429)
    ttl = SMS_TTL
    conn.execute("UPDATE mfa_challenges SET status='expired' WHERE user_id=? AND kind=? AND status='pending'", (user["id"], kind))
    cid, code = secrets.token_urlsafe(12), f"{secrets.randbelow(10 ** 6):06d}"
    conn.execute("INSERT INTO mfa_challenges (id, user_id, kind, sid_hash, secret, status, created, expires, ip, ua) VALUES (?,?,?,?,?,'pending',?,?,?,?)",
                 (cid, user["id"], kind, sid_hash, _hash(cid, code), now, now + ttl, ctx.get("ip", ""), ctx.get("ua", "")))
    conn.commit()
    try:
        route = sms.send(conn, user["mfa_phone"], user_id=user["id"], text=smsfmt.code(code, ttl, ctx.get("ip", ""), "sign-in" if kind == "sms" else "phone confirmation"))
    except sms.SmsError as e:  # the reason, never the key and never the code
        conn.execute("UPDATE mfa_challenges SET status='expired' WHERE id=?", (cid,))
        conn.commit()
        audit.log("auth.sms_code_failed", "medium", f"could not send: {e.message[:120]}", _actor(user), ctx.get("ip", "-"), conn=conn)
        raise MfaError(e.message, e.status)
    audit.log("auth.sms_code_sent", "info", f"{kind} code sent to {sms.mask(user['mfa_phone'])} by {route}", _actor(user), ctx.get("ip", "-"), conn=conn)
    return {"sent_to": sms.mask(user["mfa_phone"]), "expires_in": ttl, "resend_after": 30, "route": route}


# ------------------------------------------------------------------ push approval with number matching
def _expire(conn) -> None:
    conn.execute("UPDATE mfa_challenges SET status='expired' WHERE kind='push' AND status='pending' AND expires < ?", (_now(),))
    conn.commit()


def start_push(conn, user, sid_hash: str, ip: str, ua: str) -> dict:
    _expire(conn)
    now = _now()
    bad = conn.execute("SELECT COUNT(*) FROM mfa_challenges WHERE user_id=? AND kind='push' AND status IN ('denied','expired') AND created > ?", (user["id"], now - 1800)).fetchone()[0]
    if bad >= 3:
        audit.log("auth.push_paused", "high", f"{bad} refused or unanswered approval requests in 30 min (possible MFA-fatigue attack)", _actor(user), ip, conn=conn)
        raise MfaError("Approval requests are paused for a while because several went unanswered or were refused. Use another method.", 429)
    if not conn.execute("SELECT 1 FROM sessions WHERE user_id=? AND pending_mfa=0 LIMIT 1", (user["id"],)).fetchone():
        raise MfaError("No other device is signed in as you, so there is nobody to approve this. Use another method.", 409)
    conn.execute("UPDATE mfa_challenges SET status='expired' WHERE user_id=? AND kind='push' AND status='pending'", (user["id"],))
    cid, number = secrets.token_urlsafe(12), random.SystemRandom().randint(10, 99)
    conn.execute("INSERT INTO mfa_challenges (id, user_id, kind, sid_hash, number, status, created, expires, ip, ua) VALUES (?,?,'push',?,?,'pending',?,?,?,?)",
                 (cid, user["id"], sid_hash, number, now, now + PUSH_TTL, ip, ua))
    conn.commit()
    audit.log("auth.push_requested", "info", f"approval requested from {ip}", _actor(user), ip, conn=conn)
    from . import tgbot  # imported here: the bot module uses this one

    tgbot.push_request(user["id"], cid)
    return {"id": cid, "number": number, "expires_in": PUSH_TTL}


def push_status(conn, user, sid_hash: str) -> dict:
    _expire(conn)
    row = conn.execute("SELECT * FROM mfa_challenges WHERE user_id=? AND kind='push' AND sid_hash=? ORDER BY created DESC LIMIT 1", (user["id"], sid_hash)).fetchone()
    if not row:
        return {"status": "none"}
    return {"status": row["status"], "id": row["id"], "expires_in": max(0, int(row["expires"] - _now()))}


def consume_push(conn, user, sid_hash: str) -> bool:
    row = conn.execute("SELECT id FROM mfa_challenges WHERE user_id=? AND kind='push' AND sid_hash=? AND status='approved' ORDER BY created DESC LIMIT 1", (user["id"], sid_hash)).fetchone()
    if not row:
        return False
    conn.execute("UPDATE mfa_challenges SET status='used' WHERE id=?", (row["id"],))
    conn.commit()
    return True


def pending_for(conn, user) -> list[dict]:
    """What a signed-in device is asked: who is signing in, and three numbers to choose from (the right one among two decoys, in a stable order)."""
    _expire(conn)
    out = []
    for r in conn.execute("SELECT * FROM mfa_challenges WHERE user_id=? AND kind='push' AND status='pending' ORDER BY created DESC", (user["id"],)).fetchall():
        rnd = random.Random(r["id"])
        decoys = rnd.sample([n for n in range(10, 100) if n != r["number"]], 2)
        opts = decoys + [r["number"]]
        rnd.shuffle(opts)
        out.append({"id": r["id"], "ip": r["ip"], "device": device_name(r["ua"]), "created": r["created"], "expires_in": max(0, int(r["expires"] - _now())), "options": opts})
    return out


def answer_push(conn, user, cid: str, number: int | None, approver: str, ip: str) -> str:
    _expire(conn)
    row = conn.execute("SELECT * FROM mfa_challenges WHERE id=? AND user_id=? AND kind='push'", (cid, user["id"])).fetchone()
    if not row or row["status"] != "pending":
        raise MfaError("That request is no longer waiting.", 404)
    if number is None:
        conn.execute("UPDATE mfa_challenges SET status='denied', decided_by=? WHERE id=?", (approver, cid))
        conn.commit()
        audit.log("auth.push_denied", "high", f"approval refused; the request came from {row['ip']}. Change the password if this was not you", _actor(user), ip, conn=conn)
        return "denied"
    if int(number) != row["number"]:
        conn.execute("UPDATE mfa_challenges SET status='denied', decided_by=? WHERE id=?", (approver, cid))
        conn.commit()
        audit.log("auth.push_wrong_number", "high", f"wrong number chosen for a request from {row['ip']} (possible approval-by-reflex)", _actor(user), ip, conn=conn)
        return "denied"
    conn.execute("UPDATE mfa_challenges SET status='approved', decided_by=? WHERE id=?", (approver, cid))
    conn.commit()
    audit.log("auth.push_approved", "info", f"sign-in from {row['ip']} approved on another device", _actor(user), ip, conn=conn)
    return "approved"


# ------------------------------------------------------------------ trusted devices and risk
def _tok_hash(t: str) -> str:
    return hashlib.sha256(t.encode()).hexdigest()


def trust_device(conn, user, ip: str, ua: str, days: int) -> str:
    token = secrets.token_urlsafe(32)
    now = _now()
    conn.execute("INSERT INTO trusted_devices (user_id, token_hash, label, ip, created, last_used, expires) VALUES (?,?,?,?,?,?,?)",
                 (user["id"], _tok_hash(token), device_name(ua), ip, now, now, now + days * 86400))
    conn.commit()
    return token


def is_trusted(conn, user, token: str | None) -> bool:
    if not token:
        return False
    row = conn.execute("SELECT id, expires FROM trusted_devices WHERE user_id=? AND token_hash=?", (user["id"], _tok_hash(token))).fetchone()
    if not row or row["expires"] < _now():
        return False
    conn.execute("UPDATE trusted_devices SET last_used=? WHERE id=?", (_now(), row["id"]))
    conn.commit()
    return True


def assess(conn, user, ip: str, ua: str, dev_id: str | None, pol: dict) -> dict:
    """A score from what is odd about this sign-in. Each reason carries points; 40 or more is high, 20 or more is medium."""
    reasons: list[tuple[int, str]] = []
    now = _now()
    prior = conn.execute("SELECT COUNT(*) FROM login_history WHERE user_id=? AND outcome IN ('success','trusted')", (user["id"],)).fetchone()[0]
    dh = _tok_hash(dev_id) if dev_id else ""
    if prior:
        if not dh or not conn.execute("SELECT 1 FROM login_history WHERE user_id=? AND device=? AND outcome IN ('success','trusted') LIMIT 1", (user["id"], dh)).fetchone():
            reasons.append((30, "A device this account has not used before"))
        if not conn.execute("SELECT 1 FROM login_history WHERE user_id=? AND net=? AND outcome IN ('success','trusted') LIMIT 1", (user["id"], net_of(ip))).fetchone():
            reasons.append((20, "A network this account has not signed in from before"))
        last = conn.execute("SELECT ip, ts FROM login_history WHERE user_id=? AND outcome IN ('success','trusted') ORDER BY ts DESC LIMIT 1", (user["id"],)).fetchone()
        if last and now - last["ts"] < 600 and net_of(last["ip"]).split(".")[:2] != net_of(ip).split(".")[:2]:
            reasons.append((25, "A second location within ten minutes of the last sign-in"))
    h = time.localtime(now).tm_hour
    if h < 6 or h >= 23:
        reasons.append((10, "An unusual hour"))
    fails = conn.execute("SELECT COUNT(*) FROM login_history WHERE user_id=? AND outcome='password_failed' AND ts > ?", (user["id"], now - 3600)).fetchone()[0]
    if fails >= 3:
        reasons.append((20, f"{fails} failed password attempts in the last hour"))
    if conn.execute("SELECT 1 FROM intel_ips WHERE ip=? LIMIT 1", (ip,)).fetchone():
        reasons.append((40, "The address is on a threat-intelligence list"))
    score = min(100, sum(p for p, _ in reasons))
    level = next(name for floor, name in LEVELS if score >= floor)
    return {"score": score, "level": level, "reasons": [t for _, t in reasons], "device": dh}


def record(conn, user_id: int, ip: str, ua: str, risk: dict | None, outcome: str, method: str = "") -> None:
    risk = risk or {"score": 0, "reasons": [], "device": ""}
    conn.execute("INSERT INTO login_history (user_id, ts, ip, net, device, ua, risk, reasons, outcome, method) VALUES (?,?,?,?,?,?,?,?,?,?)",
                 (user_id, _now(), ip, net_of(ip), risk.get("device", ""), (ua or "")[:200], risk["score"], json.dumps(risk["reasons"]), outcome, method))
    if outcome in ("success", "trusted"):
        bg = conn.execute("SELECT username, break_glass FROM users WHERE id=?", (user_id,)).fetchone()
        if bg and bg["break_glass"]:  # the emergency account is for emergencies: every use is loud
            conn.execute("UPDATE users SET break_glass_tested=? WHERE id=?", (_now(), user_id))
            audit.log("auth.break_glass_used", "critical", f"emergency account {bg['username']} signed in from {ip}", f"user:{user_id}", ip, conn=conn)
            notify.send("Emergency (break-glass) account used", f"{bg['username']} signed in from {ip}. If this was not a planned emergency, treat it as a compromise.", 4)
        from . import tgbot

        tgbot.login_alert(user_id, ip, ua, risk, method)
    conn.execute("DELETE FROM login_history WHERE user_id=? AND id NOT IN (SELECT id FROM login_history WHERE user_id=? ORDER BY ts DESC LIMIT 200)", (user_id, user_id))
    conn.commit()


def decide(conn, user, risk: dict, pol: dict, trusted: bool) -> dict:
    """What the sign-in must do next: which methods to offer, or nothing when a trusted device signs in normally."""
    methods = usable(pol, enrolled(conn, user))
    second = [m for m in methods if m in ("totp", "email", "sms", "push")]
    if pol["remember_days"] and trusted and risk["level"] == "low" and second:
        return {"skip": True, "methods": [], "why": "trusted device"}
    if second:
        if pol["risk_based"] and risk["level"] == "high" and "email" in second and len(second) > 1:
            second = [m for m in second if m != "email"]  # a hostile-looking sign-in should not rest on the weakest factor
        if pol["risk_based"] and risk["level"] == "high" and "sms" in second and len(second) > 1:
            second = [m for m in second if m != "sms"]  # nor on a phone number, which a SIM swap can take over
        return {"skip": False, "methods": second, "why": ""}
    if pol["risk_based"] and risk["level"] == "high" and user.get("email_verified") and user.get("email") and policy_allows_email(pol):
        return {"skip": False, "methods": ["email"], "why": "risk"}  # someone with no second step enrolled is still asked, by e-mail, when the sign-in looks hostile
    return {"skip": True, "methods": [], "why": "no second step enrolled"}


def policy_allows_email(pol: dict) -> bool:
    return bool(pol["allowed"].get("email", True))


def history(conn, user_id: int, limit: int = 15) -> list[dict]:
    rows = conn.execute("SELECT * FROM login_history WHERE user_id=? ORDER BY ts DESC LIMIT ?", (user_id, limit)).fetchall()
    return [{"ts": r["ts"], "ip": r["ip"], "device": device_name(r["ua"]), "risk": r["risk"], "reasons": json.loads(r["reasons"] or "[]"), "outcome": r["outcome"], "method": r["method"]} for r in rows]


# ------------------------------------------------------------------ recovery
def request_recovery(conn, user, ip: str, reason: str) -> dict:
    row = conn.execute("SELECT id, status FROM mfa_recovery WHERE user_id=? AND status IN ('pending','approved') ORDER BY requested DESC LIMIT 1", (user["id"],)).fetchone()
    if row:
        return {"id": row["id"], "status": row["status"]}
    cur = conn.execute("INSERT INTO mfa_recovery (user_id, requested, reason, ip, status) VALUES (?,?,?,?, 'pending')", (user["id"], _now(), (reason or "")[:300], ip))
    conn.commit()
    audit.log("auth.recovery_requested", "high", f"{user['username']} cannot use any sign-in method and asked for recovery from {ip}", _actor(user), ip, conn=conn)
    notify.send("Account recovery requested", f"{user['username']} cannot complete two-step sign-in and asked an administrator to approve recovery (from {ip}). Review it under Settings, Sign-in policy.", 3,
                meta={"rows": [("", "Person", user["username"]), ("", "Network", ip), ("", "Reason", (reason or "No reason given.")[:300])],
                      "action": "Confirm it is really them, by phone or in person, then approve or decline under Settings, Sign-in policy. You cannot approve your own request.", "path": "/settings", "tone": "high", "label": "Needs a decision"})
    return {"id": cur.lastrowid, "status": "pending"}


def recovery_list(conn) -> list[dict]:
    rows = conn.execute("SELECT r.*, u.username FROM mfa_recovery r JOIN users u ON u.id=r.user_id ORDER BY r.requested DESC LIMIT 50").fetchall()
    now = _now()
    return [{"id": r["id"], "user": r["username"], "user_id": r["user_id"], "requested": r["requested"], "reason": r["reason"], "ip": r["ip"],
             "status": "expired" if r["status"] == "approved" and r["expires"] and r["expires"] < now else r["status"], "decided_by": r["decided_by"], "decided": r["decided"]} for r in rows]


def approve_recovery(conn, rid: int, admin: dict) -> dict:
    r = conn.execute("SELECT * FROM mfa_recovery WHERE id=?", (rid,)).fetchone()
    if not r or r["status"] != "pending":
        raise MfaError("That request is not waiting for a decision.", 404)
    if r["user_id"] == admin["id"]:
        raise MfaError("You cannot approve your own recovery. Another administrator has to.", 403)
    raw = secrets.token_hex(5)
    code = f"{raw[:5]}-{raw[5:]}"
    conn.execute("UPDATE mfa_recovery SET status='approved', decided_by=?, decided=?, code_hash=?, expires=? WHERE id=?",
                 (_actor(admin), _now(), crypto.hmac_hex(crypto.pepper(), code.encode()), _now() + RECOVERY_TTL, rid))
    conn.commit()
    user = db.one(conn, "SELECT * FROM users WHERE id=?", (r["user_id"],))
    emailed = False
    if user and user.get("email_verified") and user.get("email") and smtp_ready(conn):
        try:
            subject, text, html = mailtpl.render("recovery_code", {"user": user["username"], "code": code, "hours": RECOVERY_TTL // 3600})
            notify.send_mail(notify.load(conn), [user["email"]], subject, text, html=html)
            emailed = True
        except Exception:
            emailed = False
    audit.log("auth.recovery_approved", "high", f"recovery approved for user {r['user_id']}; code {'e-mailed' if emailed else 'handed over by the administrator'}", _actor(admin), "-", conn=conn)
    return {"code": code, "emailed": emailed, "to": mask(user["email"]) if emailed else "", "expires_in": RECOVERY_TTL}


def deny_recovery(conn, rid: int, admin: dict) -> None:
    r = conn.execute("SELECT status FROM mfa_recovery WHERE id=?", (rid,)).fetchone()
    if not r or r["status"] != "pending":
        raise MfaError("That request is not waiting for a decision.", 404)
    conn.execute("UPDATE mfa_recovery SET status='denied', decided_by=?, decided=? WHERE id=?", (_actor(admin), _now(), rid))
    conn.commit()
    audit.log("auth.recovery_denied", "medium", f"recovery request {rid} denied", _actor(admin), "-", conn=conn)


def use_recovery_code(conn, user_id: int, code: str) -> bool:
    code = (code or "").strip().lower()
    row = conn.execute("SELECT id FROM mfa_recovery WHERE user_id=? AND status='approved' AND expires > ? AND code_hash=?", (user_id, _now(), crypto.hmac_hex(crypto.pepper(), code.encode()))).fetchone()
    if not row:
        return False
    conn.execute("UPDATE mfa_recovery SET status='used' WHERE id=?", (row["id"],))
    conn.commit()
    return True


def recovery_status(conn, user_id: int) -> dict:
    r = conn.execute("SELECT status, expires FROM mfa_recovery WHERE user_id=? ORDER BY requested DESC LIMIT 1", (user_id,)).fetchone()
    if not r:
        return {"status": "none"}
    if r["status"] == "approved" and r["expires"] and r["expires"] < _now():
        return {"status": "expired"}
    return {"status": r["status"]}


# ------------------------------------------------------------------ assurance for administrators
def assurance(conn) -> list[dict]:
    pol = policy(conn)
    out = []
    for u in db.rows(conn, "SELECT * FROM users WHERE deleted IS NULL ORDER BY username"):
        methods = enrolled(conn, u)
        s = strength(conn, u, pol)
        last = conn.execute("SELECT ts, ip FROM login_history WHERE user_id=? AND outcome IN ('success','trusted') ORDER BY ts DESC LIMIT 1", (u["id"],)).fetchone()
        out.append({"id": u["id"], "username": u["username"], "role": u["role"], "methods": methods, "usable": usable(pol, methods), "strength": STRENGTH_LABEL[s],
                    "required": STRENGTH_LABEL[required(pol, u["role"])], "meets": s >= required(pol, u["role"]),
                    "backup_codes": conn.execute("SELECT COUNT(*) FROM backup_codes WHERE user_id=? AND used=0", (u["id"],)).fetchone()[0],
                    "trusted_devices": conn.execute("SELECT COUNT(*) FROM trusted_devices WHERE user_id=? AND expires > ?", (u["id"], _now())).fetchone()[0],
                    "email": mask(u["email"]) if u.get("email") else "", "email_verified": bool(u.get("email_verified")),
                    "last_login": last["ts"] if last else None, "last_ip": last["ip"] if last else ""})
    return out


def reset_user(conn, target: dict, admin: dict) -> None:
    """Take every second step away from a user (lost phone, left the company): they must enrol again at next sign-in. Sessions end at once."""
    uid = target["id"]
    conn.execute("UPDATE users SET totp_sealed=NULL, mfa_enabled=0, email_mfa=0, push_enabled=0, sms_mfa=0, phone_verified=0, mfa_phone='', last_totp_step=0 WHERE id=?", (uid,))
    for t in ("passkeys", "backup_codes", "trusted_devices", "mfa_challenges"):
        conn.execute(f"DELETE FROM {t} WHERE user_id=?", (uid,))
    conn.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
    conn.commit()
    audit.log("admin.mfa_reset", "high", f"all sign-in methods removed for {target['username']}", _actor(admin), "-", conn=conn)
    notify_user(conn, target, "mfa_changed", {"what": "An administrator removed all your sign-in methods. You will set them up again at your next sign-in", "url": config.PUBLIC_URL + "/settings" if config.PUBLIC_URL else ""})
