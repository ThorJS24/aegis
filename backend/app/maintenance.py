"""Background housekeeping: purge expired sessions and nonces, remind about reporting deadlines, re-verify the audit chain."""
import logging
import threading
import time

from .bus import bus
from . import audit, config, db, metrics, notify, security

log = logging.getLogger("aegis.maintenance")
FULL_VERIFY_EVERY = 1800


def _flag(conn, key: str) -> bool:
    """Returns True the first time a key is seen (used to send each reminder once)."""
    if conn.execute("SELECT 1 FROM settings WHERE key=?", (key,)).fetchone():
        return False
    conn.execute("INSERT INTO settings (key, value) VALUES (?, '1')", (key,))
    conn.commit()
    return True


def _stale(conn, key: str, seconds: int) -> bool:
    """True when the job named by this settings key has not run in `seconds`; records that it is running now."""
    r = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    now = time.time()
    if r and now - float(r["value"]) < seconds:
        return False
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (key, str(now)))
    conn.commit()
    return True


def tick(conn, full_verify: bool = False) -> dict:
    now = time.time()
    done = {}
    done["sessions"] = conn.execute("DELETE FROM sessions WHERE last_seen < ? OR created < ?", (now - config.SESSION_IDLE, now - config.SESSION_ABSOLUTE)).rowcount
    done["roles_reverted"] = security.expire_roles(conn)
    try:
        from . import routes_access

        days = int((conn.execute("SELECT value FROM settings WHERE key='dormant_days'").fetchone() or {"value": "0"})["value"] or 0)
        if days and _stale(conn, "job:dormant", 3600):
            done["dormant_off"] = routes_access.switch_off_dormant(conn, days)
    except Exception:
        log.exception("dormant-account check failed")
    done["nonces"] = conn.execute("DELETE FROM nonces WHERE ts < ?", (now - 300,)).rowcount
    conn.execute("DELETE FROM blocked_ips WHERE until < ?", (now,))
    conn.execute("DELETE FROM challenges WHERE exp < ?", (now,))
    conn.commit()
    reminders = 0
    for i in conn.execute("SELECT * FROM incidents WHERE deleted IS NULL AND status != 'closed'").fetchall():
        for kind, deadline, reported, lead in (("certin", i["certin_deadline"], i["certin_reported"], 3600), ("dpdp", i["dpdp_deadline"], i["dpdp_reported"], 6 * 3600)):
            if not deadline or reported:
                continue
            left = deadline - now
            label = "CERT-In 6-hour report" if kind == "certin" else "DPDP 72-hour report"
            if left <= 0 and _flag(conn, f"remind:{i['id']}:{kind}:overdue"):
                notify.send(f"OVERDUE: {label} for incident #{i['id']}", f"{i['title']}\nThe deadline has passed. File the report now and record why it was late.", 4)
                reminders += 1
            elif 0 < left <= lead and _flag(conn, f"remind:{i['id']}:{kind}:soon"):
                notify.send(f"{label} due in {int(left // 60)} minutes: incident #{i['id']}", i["title"], 3)
                reminders += 1
    done["reminders"] = reminders
    try:
        from . import routes_platform

        done["purged"] = routes_platform.purge(conn)
    except Exception:
        log.exception("retention purge failed")
    try:
        from . import services

        stale = conn.execute("SELECT MAX(added) FROM intel_ips").fetchone()[0]
        if (not stale or now - stale > 7 * 86400) and _flag(conn, f"intel:{int(now // (86400))}"):  # at most one attempt a day
            done["intel"] = services.refresh_intel(conn)
    except Exception:
        log.exception("intel refresh failed")
    try:
        from . import scheduler

        done["reports_sent"] = scheduler.tick(conn)
    except Exception:
        log.exception("scheduled reports failed")
    try:
        done["snapshot"] = metrics.take(conn)  # trend history for the Metrics page (at most every 30 minutes)
    except Exception:
        log.exception("snapshot failed")
    try:
        from . import drift, lifecycle

        from . import live

        done["live_purged"] = live.purge(conn)
        from . import selfcheck

        if _stale(conn, "selfcheck:last", 86400):  # the self-checks run about once a day
            res = selfcheck.run(conn)
            live.publish("selfcheck", {"counts": res["counts"], "text": f"{res['counts']['fail']} failing, {res['counts']['warn']} warning"})
            done["selfchecks"] = res["counts"]
        done["drift"] = drift.snapshot(conn)
        done["trash_purged"] = lifecycle.purge_expired(conn)
    except Exception:
        log.exception("drift snapshot / trash purge failed")
    try:
        from . import anchors

        if anchors.enabled(conn) and _stale(conn, "anchor:last", anchors.config(conn)["every_hours"] * 3600):
            done["anchor"] = anchors.create(conn)["seq"]
    except Exception:
        log.exception("audit anchoring failed")
    if full_verify:
        res = audit.verify_chain(conn, full=True)
        done["audit_ok"] = res["ok"]
        if not res["ok"] and _flag(conn, f"chain-broken:{res['broken_id']}"):
            audit.log("forensics.chain_broken", "critical", f"hash chain broken at entry {res['broken_id']}", conn=conn)
            notify.send("Audit trail tampering detected", f"The hash chain is broken at entry {res['broken_id']}.", 4)
    return done


def _loop():
    last_full = 0.0
    while True:
        time.sleep(60)
        if not bus.is_leader():  # one worker does the housekeeping
            continue
        try:
            conn = db.connect()
            try:
                full = time.time() - last_full > FULL_VERIFY_EVERY
                tick(conn, full_verify=full)
                if full:
                    last_full = time.time()
            finally:
                conn.close()
        except Exception:
            log.exception("maintenance tick failed")


def start():
    threading.Thread(target=_loop, daemon=True, name="maintenance").start()
