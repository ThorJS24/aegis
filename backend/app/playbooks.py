"""Playbooks: small, reviewable automations that run when an alert matches. Deliberately limited to four safe actions.

  block_ip     block the alert's source address for a while (never a trusted or private address)
  create_task  open a remediation task from a template
  notify       send the alert to the configured webhook / e-mail
  webhook      deliver a signed event to subscribed webhooks

Simulated alerts do not trigger playbooks unless the playbook says so (useful for demos), and every playbook is rate limited, so a
noisy rule or an attacker cannot turn automation against the organisation (for example by making it block its own users).
"""
import ipaddress
import json
import logging
import re
import time

from . import config, db, notify

log = logging.getLogger("aegis.playbooks")
ACTIONS = ("block_ip", "create_task", "notify", "webhook")
MAX_RUNS_PER_HOUR = 20
_cache = {"at": 0.0, "n": 0}


def invalidate() -> None:
    _cache["at"] = 0.0


def validate(actions: list) -> list:
    if not actions or len(actions) > 6:
        raise ValueError("A playbook needs between one and six actions.")
    out = []
    for a in actions:
        t = a.get("type")
        if t not in ACTIONS:
            raise ValueError(f"Unknown action '{t}'.")
        if t == "block_ip":
            secs = int(a.get("seconds", 900))
            if not 60 <= secs <= 86400:
                raise ValueError("Block for between 1 minute and 24 hours.")
            out.append({"type": t, "seconds": secs})
        elif t == "create_task":
            title = str(a.get("title", "")).strip()[:140]
            if not title:
                raise ValueError("A task needs a title.")
            out.append({"type": t, "title": title, "priority": min(3, max(1, int(a.get("priority", 2))))})
        else:
            out.append({"type": t})
    return out


def _render(tpl: str, alert: dict) -> str:
    return re.sub(r"\{(rule|entity|severity|title)\}", lambda m: str(alert.get(m.group(1) if m.group(1) != "rule" else "rule", ""))[:60], tpl)[:140]


def _blockable(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_reserved) and ip not in config.TRUSTED_IPS


def run_for(alert: dict) -> None:
    """Called for every new alert. Never raises."""
    try:
        if time.time() - _cache["at"] > 10:
            c0 = db.connect()
            try:
                _cache.update(at=time.time(), n=c0.execute("SELECT COUNT(*) FROM playbooks WHERE enabled=1").fetchone()[0])
            finally:
                c0.close()
        if not _cache["n"]:
            return
        conn = db.connect()
        try:
            for pb in db.rows(conn, "SELECT * FROM playbooks WHERE enabled=1"):
                if pb["rule"] not in ("*", alert["rule"]) or alert["severity"] < pb["min_severity"]:
                    continue
                if alert.get("sim") and not pb["include_simulated"]:
                    continue
                recent = conn.execute("SELECT COUNT(*) FROM playbook_runs WHERE playbook_id=? AND ts > ?", (pb["id"], time.time() - 3600)).fetchone()[0]
                if recent >= MAX_RUNS_PER_HOUR:
                    _log(conn, pb["id"], alert, "skipped: hourly limit reached")
                    continue
                results = []
                for a in json.loads(pb["actions"]):
                    try:
                        results.append(_do(conn, a, alert))
                    except Exception as e:
                        results.append(f"{a['type']} failed: {type(e).__name__}")
                _log(conn, pb["id"], alert, "; ".join(results))
        finally:
            conn.close()
    except Exception:
        log.exception("playbooks failed")


def _log(conn, pid, alert, result) -> None:
    conn.execute("INSERT INTO playbook_runs (playbook_id, alert_id, ts, result) VALUES (?,?,?,?)", (pid, alert.get("id"), time.time(), result[:300]))
    conn.execute("DELETE FROM playbook_runs WHERE id < (SELECT MAX(id) FROM playbook_runs) - 1000")
    conn.commit()


def _do(conn, a: dict, alert: dict) -> str:
    t = a["type"]
    if t == "block_ip":
        ip = str(alert.get("entity", ""))
        if not _blockable(ip):
            return f"block_ip skipped ({ip[:40]} is not a public address)"
        from . import shield

        shield.block_ip(ip, a["seconds"], f"playbook: {alert['rule']}")
        return f"blocked {ip} for {a['seconds']}s"
    if t == "create_task":
        conn.execute("INSERT INTO tasks (title, detail, priority, owner, created, source_kind, source_id) VALUES (?,?,?,?,?,?,?)",
                     (_render(a["title"], alert), f"Created by a playbook from alert {alert.get('id')}: {alert.get('summary', '')[:300]}", a["priority"], "", time.time(), "playbook", str(alert.get("id"))))
        conn.commit()
        return "task created"
    if t == "notify":
        notify.send(alert.get("title", "Alert"), str(alert.get("summary", "")), alert.get("severity", 3))
        return "notification sent"
    if t == "webhook":
        from . import services

        n = services.fire("playbook.ran", {"rule": alert["rule"], "entity": alert.get("entity"), "alert_id": alert.get("id")})
        return f"webhook queued to {n} endpoint(s)"
    return "unknown"
