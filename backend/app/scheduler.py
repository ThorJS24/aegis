"""Scheduled e-mail reports: a PDF security report plus a plain-text summary, sent on a daily, weekly or monthly cadence.

Times are the server's local time. Only the leader worker ticks, and each run is claimed with a compare-and-swap on `next_run`, so
a failover or a second worker can never send the same report twice. A run missed while the app was down is sent once on the next tick.
"""
import logging
import re
import time
from datetime import datetime, timedelta

from . import config, db, engine, mailtpl, notify, report

log = logging.getLogger("aegis.scheduler")
EMAIL = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")
MAX_RECIPIENTS = 10
MIN_GAP = 60  # seconds between manual sends of one schedule


def clean_recipients(items) -> list:
    out = []
    for raw in items:
        a = str(raw).strip()
        if not EMAIL.match(a) or "\r" in a or "\n" in a:
            raise ValueError(f"'{a[:60]}' is not a valid e-mail address.")
        if a.lower() not in [x.lower() for x in out]:
            out.append(a)
    if not out:
        raise ValueError("Add at least one recipient.")
    if len(out) > MAX_RECIPIENTS:
        raise ValueError(f"At most {MAX_RECIPIENTS} recipients.")
    return out


def next_run(cadence: str, weekday: int, dom: int, hour: int, after: float) -> float:
    base = datetime.fromtimestamp(after).astimezone()
    cand = base.replace(hour=hour, minute=0, second=0, microsecond=0)
    if cadence == "daily":
        pass
    elif cadence == "weekly":
        cand += timedelta(days=(weekday - cand.weekday()) % 7)
    else:  # monthly, on a day that exists in every month
        cand = cand.replace(day=dom)
    step = {"daily": lambda c: c + timedelta(days=1), "weekly": lambda c: c + timedelta(days=7),
            "monthly": lambda c: (c.replace(day=1) + timedelta(days=32)).replace(day=dom)}[cadence]
    while cand.timestamp() <= after:
        cand = step(cand)
    return cand.timestamp()


def body_data(conn) -> dict:
    o = engine.overview(conn)
    n = lambda sql, a=(): conn.execute(sql, a).fetchone()[0]
    now = time.time()
    c = o["risk_counts"]
    return {"org": o["org"]["name"], "generated": time.strftime("%Y-%m-%d %H:%M", time.localtime(now)) + " (server time)", "posture": o["posture"],
            "maturity": o["maturity"].get("name") or o["maturity"].get("label", ""), "residual": o["residual_index"], "critical": c["critical"], "high": c["high"],
            "met": o["compliance"]["met"], "total": o["compliance_total"], "assessed": o["assessed"], "controls": o["controls_total"],
            "incidents": n("SELECT COUNT(*) FROM incidents WHERE deleted IS NULL AND status != 'closed'"), "alerts": n("SELECT COUNT(*) FROM alerts WHERE status IN ('new','ack')"),
            "tasks": n("SELECT COUNT(*) FROM tasks WHERE deleted IS NULL AND status != 'done' AND due < ?", (now,)),
            "requests": n("SELECT COUNT(*) FROM dsr WHERE status NOT IN ('fulfilled','rejected') AND due < ?", (now,))}


def body_text(conn) -> str:
    d = body_data(conn)
    lines = [
        f"Aegis security report for {d['org']}",
        f"Generated {d['generated']}",
        "",
        f"Security posture: {d['posture']} / 100 ({d['maturity']})",
        f"Risk remaining: {d['residual']}%   Critical: {d['critical']}   High: {d['high']}",
        f"Legal obligations met: {d['met']} of {d['total']}",
        f"Controls assessed: {d['assessed']} of {d['controls']}",
        "",
        f"Open incidents: {d['incidents']}",
        f"Open alerts: {d['alerts']}",
        f"Overdue tasks: {d['tasks']}",
        f"Overdue data principal requests: {d['requests']}",
        "",
        "The full report is attached as a PDF. Scores come from self-assessed answers and simulated or replayed events; treat them as a planning aid.",
    ]
    return "\n".join(lines)


def deliver(conn, sched: dict, manual: bool = False) -> dict:
    """Build and send one report. Never raises: the outcome is returned and logged."""
    recipients = [r.strip() for r in sched["recipients"].split(",") if r.strip()]
    cfg = notify.load(conn)
    if not cfg["smtp_host"]:
        return {"ok": False, "detail": "SMTP is not configured (Settings, Notifications)."}
    try:
        pdf = report.build(conn, "scheduled report")
        stamp = time.strftime("%Y-%m-%d")
        data = body_data(conn)
        subject, _, html = mailtpl.render("report", {"data": data, "subject": f"[Aegis] {sched['name']} {stamp}", "url": config.PUBLIC_URL})
        notify.send_mail(cfg, recipients, subject, body_text(conn), [(f"aegis-report-{stamp}.pdf", "application/pdf", pdf)], html=html)  # the plain-text part keeps its established wording
        return {"ok": True, "detail": f"sent to {len(recipients)} recipient(s)" + (" (manual)" if manual else "")}
    except Exception as exc:
        log.warning("scheduled report failed: %s", exc)
        return {"ok": False, "detail": f"failed: {exc}"[:200]}


def record(conn, sid: int, result: dict) -> None:
    now = time.time()
    conn.execute("INSERT INTO report_log (schedule_id, ts, status, detail) VALUES (?,?,?,?)", (sid, now, "sent" if result["ok"] else "failed", result["detail"]))
    conn.execute("UPDATE report_schedules SET last_run=?, last_status=? WHERE id=?", (now, result["detail"] if not result["ok"] else "sent", sid))
    conn.execute("DELETE FROM report_log WHERE id < (SELECT MAX(id) FROM report_log) - 500")
    conn.commit()


def tick(conn) -> int:
    """Send every report that is due. Returns how many were attempted."""
    now, sent = time.time(), 0
    for s in db.rows(conn, "SELECT * FROM report_schedules WHERE enabled=1 AND next_run <= ?", (now,)):
        nxt = next_run(s["cadence"], s["weekday"], s["dom"], s["hour"], now)
        if conn.execute("UPDATE report_schedules SET next_run=? WHERE id=? AND next_run=?", (nxt, s["id"], s["next_run"])).rowcount != 1:
            conn.rollback()
            continue  # another worker claimed this run
        conn.commit()
        record(conn, s["id"], deliver(conn, s))
        sent += 1
    return sent
