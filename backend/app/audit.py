"""Tamper-evident audit trail: each entry stores the SHA-256 of the previous one.
Actors are pseudonymous ids (user:7) so the trail survives account deletion."""
import hashlib
import json
import re
import threading
import time
from datetime import datetime, timezone

from . import db

GENESIS = "0" * 64
SEVERITIES = ("info", "low", "medium", "high", "critical")
CATEGORIES = {
    "auth": "Authentication", "access": "Access Control", "ids": "Intrusion Detection", "fw": "Firewall",
    "data": "Data Protection", "admin": "Administration", "iot": "IoT", "siem": "SIEM", "incident": "Incident",
    "framework": "Framework", "forensics": "Forensics", "report": "Reporting",
}
_lock = threading.Lock()
_local = threading.local()  # one reusable connection per worker thread: opening a connection per entry was the main cost under load


def _thread_conn():
    c = getattr(_local, "conn", None)
    if c is None:
        c = _local.conn = db.connect()
    return c
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _clean(value, limit=300) -> str:
    return _CONTROL.sub(" ", str(value))[:limit]  # blocks log injection


def entry_hash(prev, ts, actor, ip, event, severity, detail) -> str:
    return hashlib.sha256(json.dumps([prev, ts, actor, ip, event, severity, detail]).encode()).hexdigest()


def log(event: str, severity: str = "info", detail: str = "", actor: str = "system", ip: str = "-", conn=None) -> None:
    assert severity in SEVERITIES
    conn = conn or _thread_conn()
    ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
    detail, actor, ip = _clean(detail), _clean(actor, 64), _clean(ip, 64)
    category = CATEGORIES.get(event.split(".")[0], "Other")
    try:
        with _lock:
            db.chain_lock(conn)
            row = conn.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
            prev = row["hash"] if row else GENESIS
            digest = entry_hash(prev, ts, actor, ip, event, severity, detail)
            conn.execute(
                "INSERT INTO audit (ts, actor, ip, category, event, severity, detail, prev_hash, hash) "
                "VALUES (?,?,?,?,?,?,?,?,?)", (ts, actor, ip, category, event, severity, detail, prev, digest))
            conn.commit()
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        raise
    try:  # open browsers follow the audit trail's actions (see live.py); this must never break the action itself
        from . import live

        live.from_audit(event, detail, actor)
    except Exception:
        pass
    sev = SEVERITIES.index(severity)
    if sev >= 2 and not event.startswith(("siem.", "incident.")):
        from . import siem  # lazy: avoids an import cycle

        siem.ingest("app", event, severity=sev, actor=actor, ip=ip, msg=detail[:140])


def verify_chain(conn, full: bool = False) -> dict:
    """Check the hash chain. By default only entries added since the last checkpoint are verified (fast, O(new));
    `full=True` re-verifies everything and detects edits to old entries. A background job runs the full check regularly."""
    st = conn.execute("SELECT * FROM audit_state WHERE id=1").fetchone()
    start_id, prev = (0, GENESIS) if full or not st else (st["verified_id"], st["verified_hash"])
    last_id, checked = start_id, 0
    for r in conn.execute("SELECT * FROM audit WHERE id > ? ORDER BY id", (start_id,)):
        expected = entry_hash(prev, r["ts"], r["actor"], r["ip"], r["event"], r["severity"], r["detail"])
        if r["prev_hash"] != prev or r["hash"] != expected:
            if full:
                conn.execute("INSERT INTO audit_state (id, verified_id, verified_hash, full_at, full_ok) VALUES (1,0,?,?,0) "
                             "ON CONFLICT(id) DO UPDATE SET full_at=excluded.full_at, full_ok=0", (GENESIS, time.time()))
                conn.commit()
            return {"ok": False, "count": conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0], "broken_id": r["id"], "head": None, "full": full,
                    "last_full_at": time.time() if full else (st["full_at"] if st else None), "last_full_ok": False if full else (bool(st["full_ok"]) if st and st["full_ok"] is not None else None)}
        prev, last_id, checked = r["hash"], r["id"], checked + 1
    total = conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
    now = time.time()
    if checked or full or not st:
        conn.execute("INSERT INTO audit_state (id, verified_id, verified_hash, full_at, full_ok) VALUES (1,?,?,?,?) "
                     "ON CONFLICT(id) DO UPDATE SET verified_id=excluded.verified_id, verified_hash=excluded.verified_hash, "
                     "full_at=COALESCE(?, audit_state.full_at), full_ok=COALESCE(?, audit_state.full_ok)",
                     (last_id, prev, now if full else None, 1 if full else None, now if full else None, 1 if full else None))
        conn.commit()
    st = conn.execute("SELECT * FROM audit_state WHERE id=1").fetchone()
    return {"ok": True, "count": total, "broken_id": None, "head": prev, "full": full, "checked": checked,
            "last_full_at": st["full_at"], "last_full_ok": None if st["full_ok"] is None else bool(st["full_ok"])}
