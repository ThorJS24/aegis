"""Scheduled self-checks: facts this application can observe about itself and about the records in it, compared with what people claimed.

Each check reads real state (accounts, the audit chain, incident clocks, backups, vendor reviews...) and returns pass, warn, fail or unknown.
Where a check bears on a control, a failing or warning result next to a self-assessed level of Managed (3) or better is reported as a
*mismatch*: someone said the control was in good shape and the application can see evidence that it may not be.

Nothing here changes a rating. Ratings are people's claims, and a script quietly lowering them would be a worse failure than a stale rating.
The checks run about once a day from the maintenance job, and on demand.
"""
import shutil
import time

from . import config, db, engine, security

DAY = 86400
BACKUP_EVENTS = ("admin.backup_encrypted", "admin.backup_downloaded")


def _r(id, title, status, detail, controls=()):
    return {"id": id, "title": title, "status": status, "detail": detail, "controls": list(controls)}


def _mfa(conn):
    users = db.rows(conn, "SELECT * FROM users WHERE deleted IS NULL AND role IN ('admin','analyst')")
    if not users:
        return _r("mfa", "Privileged accounts use a second factor", "unknown", "There are no administrator or analyst accounts.", ["ACC-01"])
    ok = sum(1 for u in users if security.has_second_factor(conn, u))
    st = "pass" if ok == len(users) else "warn" if ok * 2 >= len(users) else "fail"
    return _r("mfa", "Privileged accounts use a second factor", st, f"{ok} of {len(users)} administrator and analyst accounts have two-step verification, a passkey or single sign-on.", ["ACC-01"])


def _admins(conn):
    n = conn.execute("SELECT COUNT(*) FROM users WHERE deleted IS NULL AND role='admin'").fetchone()[0]
    return _r("admins", "Few administrators", "pass" if n <= 3 else "warn", f"{n} administrator account{'s' if n != 1 else ''}. More than three makes least privilege hard to defend.", ["ACC-05", "ACC-02"])


def _audit(conn):
    from . import audit

    res = audit.verify_chain(conn, full=False)
    return _r("audit", "Audit trail is intact", "pass" if res["ok"] else "fail",
              f"{res['count']} entries checked, no tampering found." if res["ok"] else f"The hash chain is broken at entry {res['broken_id']}.", ["GOV-06", "DET-01"])


def _backup(conn):
    row = conn.execute("SELECT ts FROM audit WHERE event IN (?,?) ORDER BY id DESC LIMIT 1", BACKUP_EVENTS).fetchone()
    if not row:
        return _r("backup", "A recent backup exists", "warn", "No backup has been made from this application. If you back up the database another way, record that as evidence on the backup control.", ["CLD-04"])
    from datetime import datetime

    age = (time.time() - datetime.fromisoformat(row["ts"]).timestamp()) / DAY
    return _r("backup", "A recent backup exists", "pass" if age <= 35 else "fail", f"The last backup made here was {int(age)} day{'s' if int(age) != 1 else ''} ago.", ["CLD-04"])


def _deadlines(conn):
    now = time.time()
    late = [i for i in db.rows(conn, "SELECT id, certin_deadline, certin_reported, dpdp_deadline, dpdp_reported FROM incidents WHERE deleted IS NULL AND status != 'closed'")
            if (i["certin_deadline"] and not i["certin_reported"] and i["certin_deadline"] < now) or (i["dpdp_deadline"] and not i["dpdp_reported"] and i["dpdp_deadline"] < now)]
    return _r("deadlines", "No regulatory reporting deadline has been missed", "fail" if late else "pass",
              f"Incident{'s' if len(late) > 1 else ''} {', '.join('#' + str(i['id']) for i in late)} past a CERT-In or DPDP deadline with no report recorded." if late else "No open incident is past a reporting deadline.", ["DET-06", "PRV-06"])


def _vendors(conn):
    n = conn.execute("SELECT COUNT(*) FROM vendors WHERE deleted IS NULL AND next_review IS NOT NULL AND next_review < ?", (time.time(),)).fetchone()[0]
    return _r("vendors", "Vendor reviews are up to date", "warn" if n else "pass", f"{n} vendor review{'s are' if n != 1 else ' is'} overdue." if n else "No vendor review is overdue.", ["CLD-05", "CLD-01"])


def _tasks(conn):
    n = conn.execute("SELECT COUNT(*) FROM tasks WHERE deleted IS NULL AND status != 'done' AND due IS NOT NULL AND due < ?", (time.time(),)).fetchone()[0]
    return _r("tasks", "Remediation work is on time", "warn" if n else "pass", f"{n} task{'s are' if n != 1 else ' is'} past its due date." if n else "No task is overdue.", ["GOV-03"])


def _intel(conn):
    last = conn.execute("SELECT MAX(added) FROM intel_ips").fetchone()[0]
    if not last:
        return _r("intel", "Threat-intelligence feeds are fresh", "warn", "No threat-intelligence data has been downloaded yet.", ["DET-03"])
    age = (time.time() - last) / DAY
    return _r("intel", "Threat-intelligence feeds are fresh", "pass" if age <= 14 else "warn", f"Feeds were refreshed {int(age)} day(s) ago.", ["DET-03"])


def _evidence(conn):
    flags = engine.answer_flags(conn)
    n = sum(1 for f in flags.values() if f["capped"] and f["no_evidence"])
    stale = sum(1 for f in flags.values() if f["stale"])
    st = "warn" if n or stale else "pass"
    return _r("evidence", "High ratings are backed by evidence", st, f"{n} rating{'s' if n != 1 else ''} of Managed or better without evidence or sign-off; {stale} not reviewed in {config.STALE_DAYS} days." if st == "warn" else "Every high rating has evidence or a second person's sign-off, and none is stale.", ["GOV-01"])


def _tls(conn):
    if config.SECURE_COOKIES:
        return _r("tls", "Served over HTTPS", "pass", "Secure cookies and HSTS are on (SECUREAPP_TLS=1).", ["ECO-02", "CLD-02"])
    return _r("tls", "Served over HTTPS", "unknown", "This process cannot tell whether a reverse proxy terminates TLS in front of it. Confirm that people reach it over https://, then set SECUREAPP_TLS=1 or record it as evidence.", ["ECO-02", "CLD-02"])


def _disk(conn):
    d = shutil.disk_usage(config.DATA_DIR)
    free = d.free / d.total * 100
    return _r("disk", "Enough disk space for logs and uploads", "pass" if free >= 10 else "warn" if free >= 3 else "fail", f"{free:.0f}% of the disk holding the data folder is free ({d.free / 1e9:.1f} GB).", ["DET-01"])


def _keys(conn):
    from . import keys

    late = keys.overdue(conn)
    inv = keys.inventory(conn)
    stale = inv["keys"][0]["not_under_current"]
    if late:
        return _r("keys", "Encryption keys are rotated on schedule", "warn", f"Past the {inv['policy_days']}-day rotation policy: {', '.join(late)}.", ["CRY-01"])
    if stale:
        return _r("keys", "Encryption keys are rotated on schedule", "warn", f"{stale} sealed value(s) or file(s) are still under an older master key. Press Re-seal in Settings.", ["CRY-01"])
    return _r("keys", "Encryption keys are rotated on schedule", "pass", f"Keys are within the {inv['policy_days']}-day policy and everything is sealed under the current master key.", ["CRY-01"])


def _anchors(conn):
    from . import anchors

    v = anchors.verify(conn)
    if not v["ok"]:
        return _r("anchors", "The audit trail matches its outside anchors", "fail", "; ".join(v["problems"])[:300], ["GOV-06", "DET-01"])
    if not v["configured"]:
        return _r("anchors", "The audit trail matches its outside anchors", "warn", "No outside anchor is set up. The hash chain proves the trail to itself, but someone who can rewrite the database could rewrite the chain too. Add an anchor file or webhook in Audit.", ["GOV-06", "DET-01"])
    age = (time.time() - v["last_anchor"]) / DAY if v["last_anchor"] else None
    if age is None or age > 3:
        return _r("anchors", "The audit trail matches its outside anchors", "warn", "Anchoring is set up but no anchor has been recorded in the last three days.", ["GOV-06", "DET-01"])
    return _r("anchors", "The audit trail matches its outside anchors", "pass", f"{v['anchors']} anchors agree with the trail; the last was {int(age * 24)} hours ago.", ["GOV-06", "DET-01"])


CHECKS = [_mfa, _admins, _audit, _backup, _deadlines, _vendors, _tasks, _intel, _evidence, _tls, _disk, _keys, _anchors]


def run(conn) -> dict:
    now, results = time.time(), []
    for fn in CHECKS:
        try:
            r = fn(conn)
        except Exception as e:  # a broken check is reported, not hidden, and must not stop the others
            r = _r(fn.__name__.strip("_"), fn.__name__.strip("_"), "unknown", f"The check itself failed: {str(e)[:120]}")
        conn.execute("INSERT INTO selfchecks (ts, check_id, status, detail) VALUES (?,?,?,?)", (now, r["id"], r["status"], r["detail"]))
        results.append(r)
    conn.commit()
    conn.execute("DELETE FROM selfchecks WHERE ts < ?", (now - 90 * DAY,))
    conn.commit()
    return report(conn, results)


_TITLES: dict = {}


def _describe(conn) -> dict:
    """Titles and control links for every check, from a dry run that is not stored."""
    if not _TITLES:
        for fn in CHECKS:
            try:
                r = fn(conn)
                _TITLES[r["id"]] = (r["title"], r["controls"])
            except Exception:  # noqa: BLE001 - a broken check is reported when it runs
                pass
    return _TITLES


def report(conn, results=None) -> dict:
    """The latest result of each check, how it has been trending, and the mismatches against what people claimed."""
    if results is None:
        titles, results = _describe(conn), []
        for fn in CHECKS:
            cid = fn.__name__.strip("_")
            row = conn.execute("SELECT status, detail FROM selfchecks WHERE check_id=? ORDER BY id DESC LIMIT 1", (cid,)).fetchone()
            if row:
                title, controls = titles.get(cid, (cid, []))
                results.append({"id": cid, "title": title, "status": row["status"], "detail": row["detail"], "controls": controls})
    levels = {k: v["raw"] for k, v in engine.answer_flags(conn).items()}
    out, mismatches, last = [], [], 0.0
    for r in results:
        hist = db.rows(conn, "SELECT ts, status FROM selfchecks WHERE check_id=? ORDER BY id DESC LIMIT 30", (r["id"],))
        last = max(last, hist[0]["ts"] if hist else 0.0)
        out.append({**r, "previous": hist[1]["status"] if len(hist) > 1 else None, "trend": [h["status"] for h in reversed(hist)]})
        if r["status"] in ("warn", "fail"):
            for c in r["controls"]:
                if levels.get(c, 0) >= 3:
                    mismatches.append({"control": c, "claimed": levels[c], "check": r["id"], "title": r["title"], "status": r["status"], "detail": r["detail"]})
    counts = {s: sum(1 for r in out if r["status"] == s) for s in ("pass", "warn", "fail", "unknown")}
    return {"checks": out, "counts": counts, "mismatches": mismatches, "last_run": last or None,
            "note": "Checks observe; they never change a rating. A mismatch means someone rated a control Managed or better while a check on it warns or fails."}
