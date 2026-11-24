"""Platform services: API tokens, signed outbound webhooks, playbooks, threat-intel lookups, log importers and rule-quality statistics."""
import hashlib
import hmac
import ipaddress
import json
import logging
import re
import secrets
import threading
import time
import urllib.request

from . import config, crypto, db, notify, security

log = logging.getLogger("aegis.platform")


# =================================================================== API tokens
def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()  # tokens are 256-bit random, so a plain fast hash is the right tool (nothing to brute-force)


def parse_allow(text: str) -> str:
    """Normalise a comma-separated list of addresses or networks (raises ValueError). Empty = any address."""
    out = []
    for part in (text or "").replace(";", ",").replace(" ", ",").split(","):
        if part.strip():
            out.append(str(ipaddress.ip_network(part.strip(), strict=False)))
    if len(out) > 20:
        raise ValueError("at most 20 addresses")
    return ",".join(out)


def ip_allowed(ip: str, allow: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in ipaddress.ip_network(n, strict=False) for n in allow.split(",") if n)


def make_token(conn, user_id: int, name: str, role: str, days: int, ip_allow: str = "") -> tuple:
    token = "aeg_" + secrets.token_urlsafe(36)
    cur = conn.execute("INSERT INTO api_tokens (user_id, name, prefix, hash, role, expires, created, ip_allow) VALUES (?,?,?,?,?,?,?,?)",
                       (user_id, name, token[:10], _hash(token), role, time.time() + days * 86400, time.time(), ip_allow))
    conn.commit()
    return cur.lastrowid, token


def authenticate(conn, token: str, ip: str = ""):
    """Return the owning user with the role capped to the token's scope, or None."""
    row = db.one(conn, "SELECT * FROM api_tokens WHERE hash=?", (_hash(token),))
    if not row or row["expires"] < time.time():
        return None
    if row.get("ip_allow") and not ip_allowed(ip, row["ip_allow"]):
        return None  # a key limited to the systems that use it is useless from anywhere else
    user = db.one(conn, "SELECT * FROM users WHERE id=? AND deleted IS NULL", (row["user_id"],))
    if not user or user["locked_until"] > time.time() or security.is_disabled(user):
        return None
    rank = {"viewer": 0, "analyst": 1, "admin": 2}
    user["role"] = min(user["role"], row["role"], key=lambda r: rank[r])
    user["via_token"], user["token_id"], user["csrf"] = True, row["id"], ""
    if not row["last_used"] or time.time() - row["last_used"] > 60:
        conn.execute("UPDATE api_tokens SET last_used=? WHERE id=?", (time.time(), row["id"]))
        conn.commit()
    return user


# =================================================================== webhooks
EVENTS = ("alert.created", "incident.opened", "task.created", "report.sent", "playbook.ran", "test")


_hooks = {"at": 0.0, "rows": []}


def invalidate_hooks() -> None:
    _hooks["at"] = 0.0


def new_secret() -> str:
    return "whsec_" + secrets.token_urlsafe(32)


def sign(secret: str, ts: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()


def _deliver(hook: dict, event: str, data: dict) -> tuple:
    body = json.dumps({"event": event, "ts": time.time(), "data": data}, default=str).encode()
    ts = str(int(time.time()))
    secret = crypto.unseal(hook["secret"], b"webhook").decode()
    last = "never tried"
    for attempt, wait in enumerate((0, 1, 4)):
        time.sleep(wait)
        try:
            notify.check_url(hook["url"])  # resolved again at send time
            req = urllib.request.Request(hook["url"], body, {"Content-Type": "application/json", "User-Agent": "aegis-webhook/1.0", "X-Aegis-Event": event,
                                                              "X-Aegis-Timestamp": ts, "X-Aegis-Signature": sign(secret, ts, body)})
            with urllib.request.urlopen(req, timeout=8) as r:
                if 200 <= r.status < 300:
                    return True, f"HTTP {r.status} (attempt {attempt + 1})"
                last = f"HTTP {r.status}"
        except Exception as e:
            last = f"{type(e).__name__}: {str(e)[:100]}"
    return False, f"failed after 3 attempts ({last})"


def _run_hook(hook: dict, event: str, data: dict) -> None:
    ok, detail = _deliver(hook, event, data)
    conn = db.connect()
    try:
        conn.execute("INSERT INTO webhook_log (hook_id, ts, event, ok, detail) VALUES (?,?,?,?,?)", (hook["id"], time.time(), event, int(ok), detail))
        conn.execute("DELETE FROM webhook_log WHERE id < (SELECT MAX(id) FROM webhook_log) - 500")
        conn.commit()
    finally:
        conn.close()


def fire(event: str, data: dict, wait: bool = False) -> int:
    """Queue deliveries to every enabled webhook subscribed to this event. Never blocks the caller and never raises."""
    try:
        if time.time() - _hooks["at"] > 10:  # alerts can arrive in bursts: do not hit the database for each one
            conn = db.connect()
            try:
                _hooks.update(at=time.time(), rows=db.rows(conn, "SELECT * FROM webhooks WHERE enabled=1"))
            finally:
                conn.close()
        hooks = [h for h in _hooks["rows"] if "*" in h["events"].split(",") or event in h["events"].split(",")]
        for h in hooks:
            if wait:
                _run_hook(h, event, data)
            else:
                threading.Thread(target=_run_hook, args=(h, event, data), daemon=True, name="webhook").start()
        return len(hooks)
    except Exception:
        log.exception("webhook dispatch failed")
        return 0


# =================================================================== threat intel
FEEDS = {"tor-exit": "https://check.torproject.org/torbulkexitlist", "feodo-c2": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"}
LABEL = {"tor-exit": "Tor exit node", "feodo-c2": "botnet command-and-control (Feodo Tracker)"}
_ipset = {"at": 0.0, "map": {}}
IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def refresh_intel(conn, fetch=None) -> dict:
    """Download the public blocklists (size-capped, https only) and replace the stored copy. `fetch` is replaced in tests."""
    def get(url):
        req = urllib.request.Request(url, headers={"User-Agent": "aegis/1.0"})
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.read(3_000_000).decode("utf-8", "replace")
    fetch = fetch or get
    out = {}
    for name, url in FEEDS.items():
        try:
            ips = {ln.strip() for ln in fetch(url).splitlines() if ln.strip() and not ln.startswith("#") and IPV4.match(ln.strip())}
            ips = {i for i in ips if not ipaddress.ip_address(i).is_private}
            if ips:  # an empty or broken answer must not wipe a good list
                conn.execute("DELETE FROM intel_ips WHERE source=?", (name,))
                conn.executemany("INSERT INTO intel_ips (ip, source, added) VALUES (?,?,?)", [(i, name, time.time()) for i in list(ips)[:60000]])
                conn.commit()
            out[name] = len(ips)
        except Exception as e:
            out[name] = f"failed: {type(e).__name__}"
    _ipset["at"] = 0.0
    return out


def intel_lookup(ip: str):
    if time.time() - _ipset["at"] > 600:
        conn = db.connect()
        try:
            _ipset["map"] = {r["ip"]: r["source"] for r in conn.execute("SELECT ip, source FROM intel_ips")}
        finally:
            conn.close()
        _ipset["at"] = time.time()
    s = _ipset["map"].get(ip)
    return {"source": s, "label": LABEL[s]} if s else None


# =================================================================== log importers
MAX_LINES = 5000


def _sshd(line):
    m = re.search(r"Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)", line)
    if m:
        return dict(source="auth", kind="auth.fail", severity=2, actor=m.group(1), ip=m.group(2), msg=f"failed login for {m.group(1)}")
    m = re.search(r"Accepted (?:password|publickey) for (\S+) from (\d+\.\d+\.\d+\.\d+)", line)
    if m:
        return dict(source="auth", kind="auth.success", severity=0, actor=m.group(1), ip=m.group(2), msg=f"login ok {m.group(1)}", data={"country": "IN"})
    return None


_NGINX = re.compile(r'^(\d+\.\d+\.\d+\.\d+) \S+ \S+ \[[^\]]+\] "(\w+) (\S+)[^"]*" (\d{3}) (\d+|-)')


def _nginx(line):
    from . import shield

    m = _NGINX.match(line)
    if not m:
        return None
    ip, method, target, status, _ = m.groups()
    path, _, query = target.partition("?")
    hits = shield.scan(path, query, None, "")
    if hits:
        sig = hits[0][0]
        return dict(source="web", kind=f"http.{sig}", severity=3, ip=ip, msg=f"{method} {path[:80]} matched {sig} ({status})", data={"status": int(status)})
    sev = 1 if status.startswith("4") else 0
    return dict(source="web", kind="http.request", severity=sev, ip=ip, msg=f"{method} {path[:80]} {status}", data={"status": int(status)})


def _windows(line):
    try:
        j = json.loads(line)
    except ValueError:
        return None
    eid = int(j.get("EventID") or j.get("event_id") or 0)
    user = str(j.get("TargetUserName") or j.get("user") or "?")[:40]
    ip = str(j.get("IpAddress") or j.get("ip") or "")
    ip = ip if IPV4.match(ip) else None
    if eid == 4625:
        return dict(source="auth", kind="auth.fail", severity=2, actor=user, ip=ip, msg=f"failed logon for {user}")
    if eid == 4624:
        return dict(source="auth", kind="auth.success", severity=0, actor=user, ip=ip, msg=f"logon {user}", data={"country": "IN"})
    if eid in (4720, 4728, 4732):
        return dict(source="auth", kind="admin.account_change", severity=2, actor=user, ip=ip, msg=f"account/group change (event {eid})")
    return None


FORMATS = {"ssh": ("Linux auth log (sshd)", _sshd), "nginx": ("nginx / Apache access log", _nginx), "windows": ("Windows events (JSON lines)", _windows)}


def parse(fmt: str, text: str) -> dict:
    if fmt not in FORMATS:
        raise ValueError("Unknown log format.")
    events, skipped = [], 0
    for n, line in enumerate(text.splitlines()):
        if n >= MAX_LINES:
            skipped += 1
            continue
        line = line.strip()
        ev = FORMATS[fmt][1](line) if line else None
        if ev:
            events.append(ev)
        elif line:
            skipped += 1
    return {"events": events, "skipped": skipped}
