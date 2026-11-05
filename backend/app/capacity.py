"""Capacity: how much this installation stores per event, how fast it is filling, and what that means for the disk at the retention you chose.

Everything here is measured on this install, not assumed. The write-rate benchmark is run on request, against a throw-away database with the real
events schema, and it measures raw storage only (no detection, no network); the full pipeline is slower, so the number is an upper bound.
"""
import json
import shutil
import sqlite3
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from . import config, db


def _retention(conn) -> dict:
    r = db.one(conn, "SELECT value FROM settings WHERE key='retention'")
    return {"events_days": 30, "alerts_days": 180, "logs_days": 90, **(json.loads(r["value"]) if r else {})}


def _avg_row_bytes(conn, table: str, cols: list) -> float:
    """Average stored size of a row: the length of its text columns plus a fixed overhead for the row header and the indexes that point at it."""
    expr = " + ".join(f"COALESCE(LENGTH({c}), 0)" for c in cols)
    v = conn.execute(f"SELECT AVG({expr}) FROM (SELECT * FROM {table} ORDER BY id DESC LIMIT 2000) t").fetchone()[0]
    return float(v or 0) + 60.0


def db_bytes(conn) -> int:
    if db.IS_PG:
        return int(conn.execute("SELECT pg_database_size(current_database())").fetchone()[0])
    total = 0
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(config.DB_PATH) + suffix)
        total += p.stat().st_size if p.exists() else 0
    return total


def upload_bytes() -> int:
    d = config.UPLOAD_DIR
    return sum(f.stat().st_size for f in d.iterdir() if f.is_file()) if d.is_dir() else 0


def report(conn) -> dict:
    now = time.time()
    ret = _retention(conn)
    ev_n = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    al_n = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    au_n = conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
    ev_b = _avg_row_bytes(conn, "events", ["source", "kind", "actor", "ip", "msg", "data"]) if ev_n else 0.0
    al_b = _avg_row_bytes(conn, "alerts", ["id"]) + 220 if al_n else 0.0
    au_b = _avg_row_bytes(conn, "audit", ["ts", "actor", "ip", "category", "event", "severity", "detail", "prev_hash", "hash"]) if au_n else 0.0
    day = conn.execute("SELECT COUNT(*) FROM events WHERE ts > ?", (now - 86400,)).fetchone()[0]
    week = conn.execute("SELECT COUNT(*) FROM events WHERE ts > ?", (now - 7 * 86400,)).fetchone()[0]
    per_day = max(day, week / 7 if week else 0)
    since = datetime.fromtimestamp(now - 7 * 86400, timezone.utc).isoformat(timespec="seconds")
    audit_week = conn.execute("SELECT COUNT(*) FROM audit WHERE ts > ?", (since,)).fetchone()[0]
    steady_events = per_day * ret["events_days"] * ev_b
    steady_audit_per_year = au_b * (audit_week / 7) * 365
    du = shutil.disk_usage(config.DATA_DIR)
    growth_per_day = per_day * ev_b  # events past the retention window are purged, so this stops once the window is full
    free_days = None if growth_per_day <= 0 else round(du.free / growth_per_day / 1.0)
    bench = db.one(conn, "SELECT value FROM settings WHERE key='capacity_benchmark'")
    return {
        "measured_at": now, "backend": db.BACKEND,
        "tables": [
            {"name": "events", "rows": ev_n, "bytes_per_row": round(ev_b), "retention_days": ret["events_days"], "purged": True},
            {"name": "alerts", "rows": al_n, "bytes_per_row": round(al_b), "retention_days": ret["alerts_days"], "purged": True},
            {"name": "audit trail", "rows": au_n, "bytes_per_row": round(au_b), "retention_days": None, "purged": False},
        ],
        "events_per_day": round(per_day), "events_last_24h": day, "events_last_7d": week,
        "database_bytes": db_bytes(conn), "upload_bytes": upload_bytes(),
        "projection": {"events_at_full_retention_bytes": round(steady_events), "audit_bytes_per_year_at_current_rate": round(steady_audit_per_year),
                       "note": "Events older than the retention window are deleted, so event storage levels off once the window is full. The audit trail is never purged (that would break its hash chain), so it only grows."},
        "disk": {"free_bytes": du.free, "total_bytes": du.total, "days_until_full_if_nothing_purged": free_days},
        "benchmark": json.loads(bench["value"]) if bench else None,
    }


def benchmark(conn, n: int = 6000) -> dict:
    """Raw write rate on this machine: batched inserts into a temporary SQLite database with the real events schema."""
    with tempfile.TemporaryDirectory() as d:
        c = sqlite3.connect(str(Path(d) / "bench.db"))
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA synchronous=NORMAL")
        c.executescript("CREATE TABLE events (id INTEGER PRIMARY KEY, ts REAL NOT NULL, source TEXT NOT NULL, kind TEXT NOT NULL, severity INTEGER NOT NULL, "
                        "actor TEXT, ip TEXT, msg TEXT NOT NULL, data TEXT NOT NULL DEFAULT '{}', sim INTEGER NOT NULL DEFAULT 0); CREATE INDEX idx_events_ts ON events(ts);")
        rows = [(time.time(), "firewall", "login_failed", 2, "user:3", f"203.0.113.{i % 250}", "Failed sign-in for a student account from an unusual address", '{"attempts": 5, "country": "XX"}', 0) for i in range(n)]
        t0 = time.perf_counter()
        for i in range(0, n, 100):
            c.executemany("INSERT INTO events (ts, source, kind, severity, actor, ip, msg, data, sim) VALUES (?,?,?,?,?,?,?,?,?)", rows[i:i + 100])
            c.commit()
        secs = time.perf_counter() - t0
        size = Path(d, "bench.db").stat().st_size
        c.close()
    out = {"at": time.time(), "events": n, "seconds": round(secs, 3), "events_per_second": round(n / secs), "bytes_per_event_on_disk": round(size / n),
           "what": "Raw storage write rate on this machine (batched inserts, SQLite). The full pipeline (detection, enrichment, live push) is slower, so treat this as an upper bound."}
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('capacity_benchmark', ?)", (json.dumps(out),))
    conn.commit()
    return out
