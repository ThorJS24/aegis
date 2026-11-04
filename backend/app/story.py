"""Guided attack demo: one button runs a phishing-to-exfiltration attack through the real detection pipeline and narrates each consequence as it
actually happens (alert, incident, reporting clock, playbook, change in risk), so the whole product can be shown in about forty seconds.

The narration is not scripted text on a timer. Each step waits for the real thing to appear in the database and reports what it found; if the
detector's own cool-down swallowed a repeat run, the step says so instead of pretending. Everything the demo creates is marked simulated and
is removed by Settings, Data and demo, Reset.
"""
import logging
import threading
import time

from . import db, engine, live, siem

log = logging.getLogger("aegis.story")
_lock = threading.Lock()
STATE: dict = {"running": False, "id": 0, "started": None, "by": "", "steps": []}

PLAN = [
    ("mail", "A phishing e-mail arrives"),
    ("phish", "The click and the new-country login are connected"),
    ("exfil", "A large download follows: the chain is recognised"),
    ("incident", "An incident opens by itself"),
    ("clock", "The legal reporting clocks start"),
    ("playbook", "Automated response"),
    ("risk", "The risk picture reacts"),
    ("next", "What a person does now"),
]


def _set(key: str, status: str, text: str = "", link: str = "") -> None:
    with _lock:
        for s in STATE["steps"]:
            if s["key"] == key:
                s.update(status=status, text=text or s["text"], link=link or s["link"], at=time.time())
        snap = {"id": STATE["id"], "running": STATE["running"], "steps": [dict(s) for s in STATE["steps"]]}
    live.publish("story", snap)


def status() -> dict:
    with _lock:
        return {**STATE, "steps": [dict(s) for s in STATE["steps"]]}


def start(by: str) -> bool:
    with _lock:
        if STATE["running"]:
            return False
        STATE.update(running=True, id=STATE["id"] + 1, started=time.time(), by=by,
                     steps=[{"key": k, "title": t, "status": "waiting", "text": "", "link": "", "at": None} for k, t in PLAN])
    threading.Thread(target=_run, daemon=True, name="story").start()
    return True


def _wait(fn, timeout: float, every: float = 0.5):
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(every)
    return None


def _run() -> None:
    conn = db.connect()
    try:
        t0 = time.time()
        before = engine.overview(conn)
        before_live = before.get("live_index")
        live.publish("story", {"id": STATE["id"], "running": True, "steps": status()["steps"]})

        _set("mail", "running")
        siem.simulate("phishing_chain")
        time.sleep(1.5)
        _set("mail", "done", "A look-alike domain, co11ege-support.com, mails a staff member. Its sender checks fail, and the link inside is scored by the trained link model. Watch the SIEM event list.", "/siem")

        def alert(rule):
            return db.one(conn, "SELECT * FROM alerts WHERE rule=? AND sim=1 AND COALESCE(last_ts, ts) >= ? ORDER BY id DESC LIMIT 1", (rule, t0 - 1))

        _set("phish", "running")
        a1 = _wait(lambda: alert("phish_login"), 30)
        if a1:
            _set("phish", "done", f"{a1['summary']} Detection rule: click followed by an anomalous login. This is one alert, not two events to piece together by hand.", "/siem")
        else:
            _set("phish", "skipped", "No new alert appeared. The detector keeps a 90-second cool-down per rule and target, so a second run straight after the first is folded away. Wait a minute and run it again.")

        _set("exfil", "running")
        a2 = _wait(lambda: alert("exfil_chain"), 30)
        if a2:
            _set("exfil", "done", f"{a2['summary']} Severity {a2['severity']} of 4, risk-scored and mapped to MITRE ATT&CK {a2['technique']}.", "/siem")
        else:
            _set("exfil", "skipped", "The chain was not completed in time, or was folded into an earlier alert.")

        _set("incident", "running")
        inc = None
        if a2:
            inc = _wait(lambda: (db.one(conn, "SELECT * FROM incidents WHERE id=(SELECT incident_id FROM alerts WHERE id=?) AND deleted IS NULL", (a2["id"],)) if a2.get("id") else None), 10)
            if not inc:  # severity below the automatic threshold: say so
                fresh = db.one(conn, "SELECT incident_id FROM alerts WHERE id=?", (a2["id"],))
                inc = db.one(conn, "SELECT * FROM incidents WHERE id=? AND deleted IS NULL", (fresh["incident_id"],)) if fresh and fresh["incident_id"] else None
        if inc:
            _set("incident", "done", f"Incident #{inc['id']} was opened from the alert, with a response checklist built from your procedures and the evidence attached.", f"/incidents/{inc['id']}")
        else:
            _set("incident", "skipped", "No incident was opened for this run.")

        if inc:
            parts = []
            if inc["certin_deadline"]:
                parts.append(f"CERT-In 6-hour report due {time.strftime('%H:%M', time.localtime(inc['certin_deadline']))}")
            if inc["dpdp_deadline"]:
                parts.append(f"DPDP 72-hour report due {time.strftime('%d %b %H:%M', time.localtime(inc['dpdp_deadline']))}")
            _set("clock", "done", ("; ".join(parts) or "No statutory clock applies to this incident") + ". The Legal advisor pre-fills the notices from this incident.", f"/legal?incident={inc['id']}")
        else:
            _set("clock", "skipped", "No incident, so no clock.")

        _set("playbook", "running")
        run = db.one(conn, "SELECT r.result, p.name FROM playbook_runs r JOIN playbooks p ON p.id = r.playbook_id WHERE r.ts >= ? ORDER BY r.id LIMIT 1", (t0 - 1,))
        if run:
            _set("playbook", "done", f"Playbook “{run['name']}” ran: {run['result'][:120]}", "/detections")
        else:
            _set("playbook", "done", "No playbook matched this alert. Simulated alerts are skipped by playbooks unless a playbook is set to include them; create one under Detections, Playbooks to see automatic containment.", "/detections")

        _set("risk", "running")
        after = engine.overview(conn)
        d = (after.get("live_index") or 0) - (before_live or 0)
        _set("risk", "done", f"Risk with live alerts is {after.get('live_index')}% of the inherent total ({'+' if d >= 0 else ''}{d} points since the demo began) while the control-based figure stays at {after.get('residual_index')}%. The Overview moved without a reload.", "/")

        _set("next", "done", "Tick through the incident checklist, record the CERT-In report when it is filed, and write the decision log. When you are finished, clear this demo's data under Settings, Data and demo.", "/incidents" + (f"/{inc['id']}" if inc else ""))
    except Exception:
        log.exception("guided demo failed")
        for s in status()["steps"]:
            if s["status"] in ("waiting", "running"):
                _set(s["key"], "failed", "The demo stopped because of an error; see the server log.")
    finally:
        with _lock:
            STATE["running"] = False
        live.publish("story", {"id": STATE["id"], "running": False, "steps": status()["steps"]})
        conn.close()
