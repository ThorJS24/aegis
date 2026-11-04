"""Application shield (pure ASGI middleware): IP blocklist, rate limiting, signature IDS on
query + JSON bodies, automatic IP blocking and hardening headers. Detections feed the SIEM."""
import json
import re
from urllib.parse import unquote
import threading
import time
from collections import defaultdict, deque

import asyncio
from concurrent.futures import ThreadPoolExecutor

from starlette.concurrency import run_in_threadpool  # noqa: F401  (kept for callers)

from . import audit, config, db, siem
from .bus import bus

SIGNATURES = {
    "sqli": re.compile(r"(\bunion\b.{0,20}\bselect\b|\b(or|and)\b\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+|;\s*(drop|delete|insert|update)\b|--\s|/\*|\bsleep\s*\(|\bwaitfor\s+delay\b|'\s*(or|and)\s*')", re.I),
    "xss": re.compile(r"<\s*/?\s*(script|iframe|object|embed|svg)|javascript:|\bon(error|load|click|mouseover|focus)\s*=", re.I),
    "traversal": re.compile(r"\.\./|\.\.\\|%2e%2e|/etc/passwd|\\windows\\system32", re.I),
    "cmdi": re.compile(r"[;&|`]\s*(cat|ls|whoami|rm|curl|wget|nc|powershell|cmd)\b|\$\(", re.I),
}
SCANNER_UA = re.compile(r"sqlmap|nikto|nmap|masscan|acunetix|dirbuster|hydra", re.I)
SKIP_KEYS = {"password", "current_password", "code", "csrf", "secret"}
FREE_TEXT = {"note", "notes", "description", "comment", "summary", "name"}  # stored + escaped: alert only
AUTH_PATHS = {"/api/auth/login", "/api/auth/mfa", "/api/auth/setup", "/api/auth/passkeys/login/options", "/api/auth/passkeys/login/verify", "/api/auth/sso/start", "/api/auth/sso/callback"}

# Inline <style> blocks are not allowed, with two exceptions that only the HTML page gets (see csp()):
#  * a per-response nonce, which the UI hands to the dialog scroll-lock library (its CSS contains scrollbar widths, so a hash would differ per machine)
#  * the hash of the toast library's static built-in stylesheet. If a dependency upgrade changes it, the e2e suite fails with a CSP console error.
# Inline style="" attributes remain allowed (chart and layout libraries set them).
TOAST_STYLE_HASH = "sha256-StEaX+se6YS7pqjzrzMIA0KaX9zF/8zAhvQXZAe5epY="
EMPTY_STYLE_HASH = "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="  # SHA-256 of "": a library appends an empty <style>; an empty sheet has no rules, so allowing it is harmless


def csp(nonce: str | None = None) -> str:
    style = "'self'" + (f" 'nonce-{nonce}' '{TOAST_STYLE_HASH}' '{EMPTY_STYLE_HASH}'" if nonce else "")
    return (f"default-src 'self'; script-src 'self'; style-src {style}; style-src-attr 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; "
            "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")


CSP = csp()
HEADERS = {
    "content-security-policy": CSP, "x-content-type-options": "nosniff", "x-frame-options": "DENY",
    "referrer-policy": "no-referrer", "permissions-policy": "geolocation=(), camera=(), microphone=()",
    "cross-origin-opener-policy": "same-origin", "cross-origin-resource-policy": "same-origin",
}

_lock = threading.Lock()
# Per-worker traffic counters for the Tech stack page. Plain integer increments: cheap, and approximate under threads, which is fine for a gauge.
COUNTS = {"requests": 0, "blocked_ip": 0, "rate_limited": 0, "ids_blocked": 0, "too_large": 0}
_flushed = dict.fromkeys(COUNTS, 0)
STREAMS = 0
# detections write to the audit trail and the SIEM: give that work its own small pool so an attack burst cannot starve ordinary requests
_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="shield")


async def _offload(fn, *args):
    return await asyncio.get_running_loop().run_in_executor(_pool, fn, *args)


_last_log: dict = {}


def flush_gauges() -> None:
    """Share this worker's numbers with the others when Redis is in use: counts as the change since the last flush, current values as they are.
    Called once a second by a small background thread, so the hot path never waits on Redis."""
    from . import siem  # imported here: siem imports this module

    delta = {k: COUNTS[k] - _flushed[k] for k in COUNTS}
    if bus.counters_add(delta):
        for k, v in delta.items():
            _flushed[k] += v
    bus.gauge_set("queue", siem._q.qsize())
    bus.gauge_set("stream", STREAMS)


def start_gauge_flusher() -> None:
    if not bus.enabled:
        return

    def loop():
        while True:
            time.sleep(1)
            try:
                flush_gauges()
            except Exception:
                pass
    threading.Thread(target=loop, daemon=True, name="gauge-flush").start()


def reset():
    with _lock:
        _last_log.clear()
    bus.reset_for_tests()


def _allow(key, limit, window) -> bool:
    return bus.allow(key, limit, window)  # shared across workers when Redis is configured, in-process otherwise


def block_ip(ip: str, seconds: int, reason: str) -> None:
    bus.block(ip, seconds)
    conn = db.connect()
    try:
        conn.execute("INSERT OR REPLACE INTO blocked_ips (ip, until, reason) VALUES (?,?,?)", (ip, time.time() + seconds, reason))
        conn.commit()
    finally:
        conn.close()
    audit.log("fw.ip_blocked", "critical", f"{ip} blocked for {seconds}s: {reason}", ip=ip)


def unblock_ip(ip: str) -> None:
    bus.unblock(ip)
    bus.clear_strikes(ip)


def _strike(ip: str) -> None:
    if ip in config.TRUSTED_IPS:
        return
    tripped = bus.strike(ip) >= config.IDS_STRIKES
    if tripped:
        bus.clear_strikes(ip)
        block_ip(ip, config.BLOCK_SECONDS, "repeated attack signatures")


def _strings(node, key=""):
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _strings(v, str(k))
    elif isinstance(node, list):
        for v in node:
            yield from _strings(v, key)
    elif isinstance(node, str):
        yield key, node


def scan(path: str, query: str, body, ua: str):
    """Returns a list of (signature, field, value, free_text)."""
    items = [("path", path)] + [(p.split("=", 1)[0], p.split("=", 1)[-1]) for p in query.split("&") if p]
    if body is not None:
        items += list(_strings(body))
    hits = []
    from urllib.parse import unquote_plus

    for field, value in items:
        if field in SKIP_KEYS:
            continue
        value = unquote_plus(value)
        for name, rx in SIGNATURES.items():
            if rx.search(value):
                hits.append((name, field, value, field in FREE_TEXT))
    if SCANNER_UA.search(ua):
        hits.append(("scanner", "user-agent", ua, False))
    return hits


def _report(ip: str, path: str, hits: list) -> bool:
    """Log detections to the audit trail and SIEM, apply strikes. Runs in a worker thread (blocking I/O)."""
    blocking = False
    for name, field, value, free in hits:
        detail = f"{name} in '{field}': {value[:80]!r}"
        if free:
            audit.log("ids.suspicious_input", "low", detail, ip=ip)
        else:
            siem.ingest("web", f"http.{name}", 3, None, ip, f"blocked {name} in {field}: {value[:60]}")
            audit.log(f"ids.{name}", "high", detail, ip=ip)
            blocking = True
    if blocking:
        _strike(ip)
    return blocking


async def _respond(send, status, payload, extra=None):
    body = json.dumps(payload).encode()
    headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]
    headers += [(k.encode(), v.encode()) for k, v in {**HEADERS, **(extra or {})}.items()]
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


class Shield:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        path = scope["path"]
        if not path.startswith("/api/"):  # static SPA assets: traversal check + headers
            if SIGNATURES["traversal"].search(unquote(path)) or ".." in path:
                ip = (scope.get("client") or ("?", 0))[0]
                await _offload(_report, ip, path, [("traversal", "path", path, False)])
                return await _respond(send, 403, {"detail": "Request blocked by the intrusion detection system."})
            return await self.app(scope, receive, self._wrap(send, scope))
        ip = (scope.get("client") or ("?", 0))[0]
        method = scope["method"]
        COUNTS["requests"] += 1

        until = bus.blocked_until(ip)
        if until:
            if until <= time.time():
                bus.unblock(ip)
            elif ip not in config.TRUSTED_IPS and not path.startswith(config.BREAKGLASS_PREFIXES):
                # break-glass: sign-in and unblock endpoints stay reachable so an administrator is never locked out
                COUNTS["blocked_ip"] += 1
                return await _respond(send, 403, {"detail": "Your address is temporarily blocked."})

        stream = path == "/api/siem/stream"
        checks = [] if stream else [("g:" + ip, *config.RATE_GLOBAL)]
        if method == "POST" and path in AUTH_PATHS:
            checks.append(("a:" + ip, *config.RATE_AUTH))
        for key, limit, window in checks:
            if not _allow(key, limit, window):
                if time.time() - _last_log.get(key, 0) > window:
                    _last_log[key] = time.time()
                    _pool.submit(audit.log, "fw.rate_limited", "medium", f"{method} {path}", "system", ip)
                COUNTS["rate_limited"] += 1
                return await _respond(send, 429, {"detail": "Too many requests. Slow down."}, {"retry-after": "30"})

        body_bytes, parsed = b"", None
        if method in ("POST", "PUT", "PATCH"):
            more = True
            raw_limit = config.upload_limit(path)  # only these routes may carry a large, non-JSON body
            raw_upload = raw_limit is not None
            limit = raw_limit or config.MAX_BODY
            while more:
                msg = await receive()
                body_bytes += msg.get("body", b"")
                more = msg.get("more_body", False)
                if len(body_bytes) > limit:
                    COUNTS["too_large"] += 1
                    return await _respond(send, 413, {"detail": "Request too large."})
            try:
                parsed = json.loads(body_bytes) if body_bytes and not raw_upload and path not in config.CONTENT_PATHS else None
            except ValueError:
                parsed = None

        headers = {k.decode(): v.decode("latin-1") for k, v in scope["headers"]}
        hits = scan(path, scope.get("query_string", b"").decode("latin-1"), parsed, headers.get("user-agent", ""))
        if hits and await _offload(_report, ip, path, hits):
            COUNTS["ids_blocked"] += 1
            return await _respond(send, 403, {"detail": "Request blocked by the intrusion detection system."})

        sent = False

        async def replay():
            nonlocal sent
            if method in ("POST", "PUT", "PATCH") and not sent:
                sent = True
                return {"type": "http.request", "body": body_bytes, "more_body": False}
            return await receive()

        await self.app(scope, replay if method in ("POST", "PUT", "PATCH") else receive, self._wrap(send, scope))

    @staticmethod
    def _wrap(send, scope):
        is_api = scope["path"].startswith("/api/")
        https = scope.get("scheme") == "https"

        async def wrapped(message):
            if message["type"] == "http.response.start":
                headers = [(k, v) for k, v in message["headers"] if k.lower() not in (b"server",)]
                have = {k.lower() for k, _ in headers}
                for k, v in HEADERS.items():
                    if k.encode() not in have:
                        headers.append((k.encode(), v.encode()))
                if is_api and b"cache-control" not in have:
                    headers.append((b"cache-control", b"no-store"))
                headers.append((b"server", b"Aegis"))
                if https:  # tell browsers to use HTTPS only for this site
                    headers.append((b"strict-transport-security", b"max-age=31536000; includeSubDomains"))
                message["headers"] = headers
            await send(message)

        return wrapped
