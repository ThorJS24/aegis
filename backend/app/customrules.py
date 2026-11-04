"""Analyst-defined detection rules (Sigma-style, deliberately small).

A rule matches events by source, kind and an optional text fragment, groups them by ip or actor,
and fires when `threshold` matches occur inside `window` seconds. Severity is capped at 3 so a
custom rule can raise alerts but never opens a regulatory incident by itself.
"""
import time
from collections import defaultdict, deque

from . import db

KINDS_NOTE = "Match on the event kind, e.g. auth.fail, http.sqli, cloud.download."
_cache = {"ts": 0.0, "rules": []}
_win: dict = defaultdict(deque)
_cool: dict = {}


def fetch(conn, where="") -> list:
    rows = db.rows(conn, "SELECT * FROM custom_rules " + where)
    for r in rows:
        r["window"] = r.pop("window_s")
    return rows


def load(conn, force=False) -> list:
    if force or time.time() - _cache["ts"] > 10:
        _cache["rules"] = fetch(conn, "WHERE enabled=1")
        _cache["ts"] = time.time()
    return _cache["rules"]


def invalidate():
    _cache["ts"] = 0.0
    _win.clear()


def matches(rule, ev) -> bool:
    if rule["source"] and ev["source"] != rule["source"]:
        return False
    if ev["kind"] != rule["kind"]:
        return False
    frag = rule["contains"].lower()
    return not frag or frag in (ev.get("msg") or "").lower()


def _entity(rule, ev) -> str:
    return str(ev.get("actor") if rule["group_by"] == "actor" else ev.get("ip")) or "?"


def evaluate(conn, ev) -> list:
    out = []
    for r in load(conn):
        if not matches(r, ev):
            continue
        ent = _entity(r, ev)
        q = _win[(r["id"], ent)]
        q.append((ev["ts"], ev["id"]))
        while q and ev["ts"] - q[0][0] > r["window"]:
            q.popleft()
        if len(q) >= r["threshold"] and ev["ts"] - _cool.get((r["id"], ent), 0) > max(90, r["window"]):
            _cool[(r["id"], ent)] = ev["ts"]
            out.append(dict(rule=f"custom:{r['id']}", title=r["name"], severity=min(3, r["severity"]), tactic=r["tactic"] or None,
                            technique=r["technique"] or None, risk_id=None, ts=ev["ts"], sim=ev["sim"], entity=ent,
                            summary=f"Custom rule '{r['name']}': {len(q)} matching events for {ent} within {r['window']} s.",
                            event_ids=[i for _, i in q][-12:], score=min(99, 40 + min(3, r["severity"]) * 12 + len(q))))
    return out


def dry_run(rule, events: list) -> dict:
    """Replay stored events against a rule without raising any alert. `events` are oldest-first dicts."""
    wins: dict = defaultdict(deque)
    hits, matched = [], 0
    last_fire: dict = {}
    for ev in events:
        if not matches(rule, ev):
            continue
        matched += 1
        ent = _entity(rule, ev)
        q = wins[ent]
        q.append((ev["ts"], ev["id"]))
        while q and ev["ts"] - q[0][0] > rule["window"]:
            q.popleft()
        if len(q) >= rule["threshold"] and ev["ts"] - last_fire.get(ent, 0) > max(90, rule["window"]):
            last_fire[ent] = ev["ts"]
            hits.append({"ts": ev["ts"], "entity": ent, "count": len(q)})
    return {"events_scanned": len(events), "events_matched": matched, "would_fire": len(hits), "examples": hits[:8]}
