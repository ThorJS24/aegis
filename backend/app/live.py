"""Live updates: a small append-only feed that every open browser follows, plus presence ("who else has this open").

The audit trail already records every meaningful action with its actor, so the feed is driven from there: audit.log() calls
from_audit(), which turns an allow-listed event into a short, safe message and the list of screens that should refresh. Nothing free-text
from the audit detail is forwarded (a deletion reason, a file name), only the action and a record number, because viewers can read this feed
and the audit page is for analysts.

The feed lives in a table, not in memory, so it works the same on SQLite and on PostgreSQL with several workers, and a worker restart loses
nothing. Rows older than an hour are purged by the maintenance job.
"""
import json
import logging
import re
import threading
import time

from . import db

log = logging.getLogger("aegis.live")
_lock = threading.Lock()
_conn = None
_names: dict = {"at": 0.0, "map": {}}
PRESENCE_TTL = 40  # seconds a heartbeat keeps someone listed

# audit event -> (screens to refresh, verb for the toast)
_ALL = ["overview", "risks", "roadmap", "compliance", "summary", "controls", "inbox"]
EVENTS = {
    "framework.control_assessed": (_ALL, "rated a control"), "framework.control_verified": (_ALL, "verified a control"),
    "framework.evidence_added": (["evidence", "controls", "overview"], "added evidence"), "framework.evidence_removed": (["evidence", "controls", "overview", "trash"], "removed evidence"),
    "framework.risk_updated": (["risks", "overview", "treatments"], "updated a risk"), "framework.risk_treatment": (["risks", "treatments", "overview"], "set a risk treatment"),
    "framework.risk_treatment_cleared": (["risks", "treatments", "overview"], "cleared a risk treatment"), "framework.risk_accept_approved": (["risks", "treatments", "overview"], "approved a risk acceptance"),
    "framework.appetite_set": (["treatments", "overview"], "changed the risk appetite"), "framework.org_updated": (_ALL + ["org"], "updated the organisation profile"),
    "framework.task_added": (["tasks", "inbox"], "added a task"), "framework.task_updated": (["tasks", "inbox"], "updated a task"), "framework.task_removed": (["tasks", "inbox", "trash"], "deleted a task"),
    "framework.vendor_added": (["vendors", "inbox"], "added a vendor"), "framework.vendor_updated": (["vendors", "inbox"], "updated a vendor"), "framework.vendor_removed": (["vendors", "inbox", "trash"], "deleted a vendor"),
    "framework.asset_added": (["assets", "risks", "overview", "roadmap"], "added an asset"), "framework.asset_updated": (["assets", "risks", "overview", "roadmap"], "updated an asset"),
    "framework.asset_removed": (["assets", "risks", "overview", "roadmap", "trash"], "deleted an asset"),
    "framework.checklist_item": (["checklists"], "updated a checklist"), "framework.soa_updated": (["soa"], "updated the Statement of Applicability"),
    "framework.continuity_added": (["continuity"], "added a continuity plan"), "framework.continuity_updated": (["continuity"], "updated a continuity plan"),
    "framework.awareness_logged": (["awareness"], "logged awareness training"), "framework.policy_updated": (["policies"], "updated a policy"),
    "incident.updated": (["incidents", "incident", "siem-stats", "overview", "inbox"], "updated incident"), "incident.comment": (["incident"], "commented on incident"),
    "incident.deleted": (["incidents", "incident", "siem-stats", "overview", "inbox", "trash"], "moved an incident to the trash"), "incident.opened": (["incidents", "siem-stats", "overview", "inbox"], "opened incident"),
    "data.restored_from_trash": (["trash", "tasks", "vendors", "assets", "incidents", "evidence", "users", "overview", "controls"], "restored an item from the trash"),
    "data.file_uploaded": (["evidence", "incident", "controls"], "attached a file"), "data.file_removed": (["incident"], "removed an attachment"),
    "legal.review_recorded": (["legal-review", "legal-setup"], "recorded a legal review"),
}
POSTURE_EVENTS = {"framework.control_assessed", "framework.control_verified", "framework.evidence_added", "framework.evidence_removed", "framework.asset_added",
                  "framework.asset_updated", "framework.asset_removed", "framework.org_updated", "framework.risk_updated", "framework.risk_treatment", "framework.risk_accept_approved"}
_NUM = re.compile(r"\bincident (\d+)")


def _db():
    global _conn
    if _conn is None:
        _conn = db.connect()
    return _conn


def _reset():
    global _conn
    try:
        _conn.close()
    except Exception:
        pass
    _conn = None


def publish(kind: str, payload: dict) -> int | None:
    """Append one event to the feed. Never raises: a live-update problem must not break the action that caused it."""
    try:
        with _lock:
            c = _db()
            try:
                cur = c.execute("INSERT INTO live_events (ts, kind, payload) VALUES (?,?,?)", (time.time(), kind, json.dumps(payload, default=str)))
                c.commit()
                return cur.lastrowid
            except Exception:
                _reset()
                raise
    except Exception:
        log.exception("live publish failed")
        return None


def _name(actor: str) -> str:
    if not actor.startswith("user:"):
        return "The system" if actor in ("system", "anonymous") else actor
    if time.time() - _names["at"] > 60:
        try:
            with _lock:
                _names["map"] = {f"user:{r['id']}": r["username"] for r in db.rows(_db(), "SELECT id, username FROM users")}
                _names["at"] = time.time()
        except Exception:
            _reset()
    return _names["map"].get(actor, "Someone")


def from_audit(event: str, detail: str, actor: str) -> None:
    spec = EVENTS.get(event)
    if not spec:
        return
    topics, verb = spec
    m = _NUM.search(detail or "")
    text = f"{_name(actor)} {verb}" + (f" #{m.group(1)}" if m and verb.endswith("incident") else "")
    publish("change", {"topics": topics, "text": text, "actor": actor, "event": event})
    if event in POSTURE_EVENTS:
        _posture(text)


def _posture(because: str) -> None:
    """When an action moves the posture score, say so: by how much, and because of what."""
    try:
        from . import engine

        with _lock:
            c = _db()
            o = engine.overview(c)
            if not o.get("org"):
                return
            now = {"posture": o["posture"], "residual": o["residual_index"], "live": o["live_index"]}
            row = c.execute("SELECT value FROM settings WHERE key='live:posture'").fetchone()
            c.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('live:posture', ?)", (json.dumps(now),))
            c.commit()
        if not row:
            return
        before = json.loads(row["value"])
        if before.get("posture") != now["posture"] or before.get("residual") != now["residual"]:
            publish("posture", {**now, "was": before.get("posture"), "delta": round(now["posture"] - before.get("posture", now["posture"]), 1),
                                "residual_delta": round(now["residual"] - before.get("residual", now["residual"]), 1), "because": because})
    except Exception:
        _reset()
        log.exception("posture event failed")


def latest(conn) -> int:
    r = conn.execute("SELECT MAX(id) FROM live_events").fetchone()
    return (r[0] if r else 0) or 0


def since(conn, last_id: int, limit: int = 100) -> list:
    rows = db.rows(conn, "SELECT id, ts, kind, payload FROM live_events WHERE id > ? ORDER BY id LIMIT ?", (last_id, limit))
    for r in rows:
        try:
            r["payload"] = json.loads(r["payload"])
        except ValueError:
            r["payload"] = {}
    return rows


def purge(conn) -> int:
    n = conn.execute("DELETE FROM live_events WHERE ts < ?", (time.time() - 3600,)).rowcount
    n += conn.execute("DELETE FROM presence WHERE ts < ?", (time.time() - 300,)).rowcount
    conn.commit()
    return n


# ------------------------------------------------------------------ presence
def beat(conn, user_id: int, resource: str, editing: bool) -> list:
    """Record that this person has the resource open (and whether they are editing it); return the others who do."""
    now = time.time()
    conn.execute("INSERT OR REPLACE INTO presence (user_id, resource, ts, editing) VALUES (?,?,?,?)", (user_id, resource, now, int(editing)))
    conn.commit()
    return db.rows(conn, "SELECT u.username, p.editing FROM presence p JOIN users u ON u.id = p.user_id WHERE p.resource=? AND p.user_id != ? AND p.ts > ? ORDER BY p.ts",
                   (resource, user_id, now - PRESENCE_TTL))


def leave(conn, user_id: int, resource: str) -> None:
    conn.execute("DELETE FROM presence WHERE user_id=? AND resource=?", (user_id, resource))
    conn.commit()
