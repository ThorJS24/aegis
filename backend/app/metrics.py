"""Trend snapshots: a row of headline numbers at most every 30 minutes, so posture and risk can be charted over time.
History is real: it starts when the app starts and is never back-filled."""
import time

from . import db, engine

MIN_GAP = 30 * 60


def take(conn, force: bool = False) -> bool:
    last = conn.execute("SELECT MAX(ts) FROM snapshots").fetchone()[0]
    if last and not force and time.time() - last < MIN_GAP:
        return False
    o = engine.overview(conn)
    if not o.get("org"):
        return False
    counts = o["risk_counts"]
    open_alerts = conn.execute("SELECT COUNT(*) FROM alerts WHERE status IN ('new','ack')").fetchone()[0]
    open_inc = conn.execute("SELECT COUNT(*) FROM incidents WHERE deleted IS NULL AND status != 'closed'").fetchone()[0]
    conn.execute("INSERT OR REPLACE INTO snapshots VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                 (time.time(), o["posture"], o["residual_index"], o["live_index"], o["assessed"], counts["critical"], counts["high"], open_alerts, open_inc,
                  o["compliance"]["met"], o["compliance_total"]))
    conn.commit()
    return True


def kpis(conn) -> dict:
    now = time.time()
    closed = db.rows(conn, "SELECT ts_open, ts_close FROM incidents WHERE deleted IS NULL AND ts_close IS NOT NULL")
    mttc = round(sum(c["ts_close"] - c["ts_open"] for c in closed) / len(closed) / 3600, 1) if closed else None
    open_ages = [round((now - r["ts_open"]) / 3600, 1) for r in db.rows(conn, "SELECT ts_open FROM incidents WHERE deleted IS NULL AND status != 'closed'")]
    days = {}
    for r in db.rows(conn, "SELECT ts, severity FROM alerts WHERE ts > ?", (now - 14 * 86400,)):
        d = time.strftime("%Y-%m-%d", time.localtime(r["ts"]))
        days.setdefault(d, {"date": d, "alerts": 0, "high": 0})
        days[d]["alerts"] += 1
        days[d]["high"] += 1 if r["severity"] >= 3 else 0
    reported = db.rows(conn, "SELECT ts_open, certin_deadline, certin_reported FROM incidents WHERE deleted IS NULL AND certin_deadline IS NOT NULL")
    on_time = [r for r in reported if r["certin_reported"] and r["certin_reported"] <= r["certin_deadline"]]
    return {"mean_hours_to_close": mttc, "closed_incidents": len(closed), "open_incident_ages_h": open_ages,
            "alerts_per_day": sorted(days.values(), key=lambda x: x["date"]),
            "certin_reports": {"due": len(reported), "on_time": len(on_time), "late_or_missing": len(reported) - len(on_time)}}
