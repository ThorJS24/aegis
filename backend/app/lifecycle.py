"""Change history and soft delete for tasks, vendors and assets (registers keep their own history, see registers.py).

Deleting moves a record to the trash: it disappears from lists, counts, search and exports but can be restored, and its history is kept.
Only an administrator can delete it for good, or it is purged after the trash retention period. Every change records who changed what,
with the old and new value of each field that differed.
"""
import json
import time

from fastapi import HTTPException

from . import db

KINDS = {
    "task": {"table": "tasks", "label": "title", "fields": ("title", "detail", "status", "priority", "owner", "due")},
    "vendor": {"table": "vendors", "label": "name", "fields": ("name", "service", "data_shared", "criticality", "personal_data", "breach_clause", "certs", "last_review", "next_review", "owner", "note")},
    "asset": {"table": "assets", "label": "name", "fields": ("name", "kind", "criticality", "data_class", "owner", "note")},
    "incident": {"table": "incidents", "label": "title", "fields": ("status", "assignee", "personal_data", "certin_deadline", "dpdp_deadline", "certin_reported", "dpdp_reported")},
    "evidence": {"table": "evidence", "label": "title", "fields": ("title", "url", "note")},
    "user": {"table": "users", "label": "username", "fields": ("role",)},
}
# stored files that belong to a record: removed from disk only when the record is deleted for good
FILES = {"incident": ("incident_files", "incident_id"), "evidence": ("files", "evidence_id")}
TRASH_DAYS = 30


def check_rev(row: dict, rev) -> None:
    """Optimistic locking: a form sends the revision it was loaded at; if someone saved since, refuse instead of silently overwriting them."""
    if rev is not None and rev != row.get("rev", rev):
        raise HTTPException(409, "Someone else changed this while you had it open. Reload to see their version, then make your change again.")


def record(conn, kind: str, rec_id: int, who: str, action: str, changes: dict | None = None) -> None:
    conn.execute("INSERT INTO record_history (kind, rec_id, ts, actor, action, changes) VALUES (?,?,?,?,?,?)",
                 (kind, rec_id, time.time(), who, action, json.dumps(changes or {}, default=str)[:4000]))
    conn.commit()


def diff(old: dict, new: dict, fields) -> dict:
    out = {}
    for f in fields:
        if f in new and old.get(f) != new[f] and not (old.get(f) in (None, "") and new[f] in (None, "")):
            if isinstance(old.get(f), int) and isinstance(new[f], bool):
                if bool(old[f]) == new[f]:
                    continue
            out[f] = [old.get(f), new[f]]
    return out


def history(conn, kind: str, rec_id: int) -> list:
    rows = db.rows(conn, "SELECT id, ts, actor, action, changes FROM record_history WHERE kind=? AND rec_id=? ORDER BY id DESC LIMIT 200", (kind, rec_id))
    for r in rows:
        try:
            r["changes"] = json.loads(r["changes"])
        except ValueError:
            r["changes"] = {}
    return rows


def soft_delete(conn, kind: str, rec_id: int, who: str, reason: str = "") -> bool:
    t = KINDS[kind]["table"]
    n = conn.execute(f"UPDATE {t} SET deleted=? WHERE id=? AND deleted IS NULL", (time.time(), rec_id)).rowcount
    conn.commit()
    if n:
        record(conn, kind, rec_id, who, "deleted", {"reason": reason} if reason else None)
    return bool(n)


def _remove_files(conn, kind: str, where: str, args: tuple) -> None:
    """Delete the stored (encrypted) files of records about to be removed for good."""
    from . import uploads

    if kind in FILES:
        table, col = FILES[kind]
        for f in db.rows(conn, f"SELECT stored FROM {table} WHERE {col} IN (SELECT id FROM {KINDS[kind]['table']} WHERE {where})", args):
            uploads.remove(f["stored"])


def restore(conn, kind: str, rec_id: int, who: str) -> bool:
    t = KINDS[kind]["table"]
    n = conn.execute(f"UPDATE {t} SET deleted=NULL WHERE id=? AND deleted IS NOT NULL", (rec_id,)).rowcount
    conn.commit()
    if n:
        record(conn, kind, rec_id, who, "restored")
    return bool(n)


def trash(conn) -> list:
    out = []
    for kind, k in KINDS.items():
        for r in db.rows(conn, f"SELECT id, {k['label']} AS label, deleted FROM {k['table']} WHERE deleted IS NOT NULL"):
            out.append({"kind": kind, "id": r["id"], "label": r["label"], "deleted": r["deleted"], "expires": r["deleted"] + TRASH_DAYS * 86400})
    return sorted(out, key=lambda r: -r["deleted"])


def purge_expired(conn, days: int = TRASH_DAYS) -> int:
    n = 0
    cutoff = time.time() - days * 86400
    for kind, k in KINDS.items():
        _remove_files(conn, kind, "deleted IS NOT NULL AND deleted < ?", (cutoff,))
        conn.execute(f"DELETE FROM record_history WHERE kind=? AND rec_id IN (SELECT id FROM {k['table']} WHERE deleted IS NOT NULL AND deleted < ?)", (kind, cutoff))
        n += conn.execute(f"DELETE FROM {k['table']} WHERE deleted IS NOT NULL AND deleted < ?", (cutoff,)).rowcount
    conn.commit()
    return n


def purge_one(conn, kind: str, rec_id: int) -> bool:
    _remove_files(conn, kind, "id=? AND deleted IS NOT NULL", (rec_id,))
    n = conn.execute(f"DELETE FROM {KINDS[kind]['table']} WHERE id=? AND deleted IS NOT NULL", (rec_id,)).rowcount
    if n:  # ids are reused, so a removed record's history must not be inherited by the next one; the audit trail keeps the fact that it was purged
        conn.execute("DELETE FROM record_history WHERE kind=? AND rec_id=?", (kind, rec_id))
    conn.commit()
    return bool(n)
