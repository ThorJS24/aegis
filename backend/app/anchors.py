"""Audit anchoring: the audit trail proves itself with a hash chain, but whoever can rewrite the database can rewrite the chain too.
An anchor records the chain's head (entry number and hash) somewhere the database cannot reach, signed with the installation's signing key.
Later, the trail can be checked against those anchors: an entry that was edited, removed, or cut off the end no longer matches.

Two places can hold an anchor, both optional and both outside the database:
  a file       one JSON line per anchor, appended. Point it at a different disk, a network share, or write-once storage.
  a webhook    the same record POSTed to a URL you control (a log service, a ticket, a message channel).
The database also keeps its own copy of every anchor, so a missing or altered line in either place shows up as a mismatch.

Limit: an attacker who controls the server *and* the anchor destination *and* the signing key can still forge history. Anchoring raises the bar
from "edit the database" to "compromise two separate systems"; it does not make forgery impossible.
"""
import json
import time
import urllib.request
from pathlib import Path

from . import audit, crypto, db, notify

KEY = "anchor"
DEFAULTS = {"path": "", "webhook": "", "every_hours": 24}


def config(conn) -> dict:
    r = db.one(conn, "SELECT value FROM settings WHERE key=?", (KEY,))
    try:
        return {**DEFAULTS, **(json.loads(r["value"]) if r else {})}
    except ValueError:
        return dict(DEFAULTS)


def save_config(conn, path: str, webhook: str, every_hours: int) -> dict:
    path, webhook = path.strip(), webhook.strip()
    if path:
        p = Path(path)
        if not p.parent.is_dir():
            raise ValueError("The folder for the anchor file does not exist.")
        if p.is_dir():
            raise ValueError("Give a file name, not a folder.")
    if webhook:
        notify.check_url(webhook)
    cfg = {"path": path, "webhook": webhook, "every_hours": max(1, min(168, int(every_hours)))}
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (KEY, json.dumps(cfg)))
    conn.commit()
    return cfg


def enabled(conn) -> bool:
    c = config(conn)
    return bool(c["path"] or c["webhook"])


def _canon(rec: dict) -> bytes:
    return json.dumps(rec, sort_keys=True, separators=(",", ":")).encode()


def create(conn, by: str = "system") -> dict:
    """Record the current head of the audit chain. Returns the anchor and where it was written."""
    head = db.one(conn, "SELECT id, hash FROM audit ORDER BY id DESC LIMIT 1")
    if not head:
        raise ValueError("The audit trail is empty.")
    last = db.one(conn, "SELECT MAX(seq) AS m FROM audit_anchors")["m"] or 0
    count = conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
    rec = {"v": 1, "seq": last + 1, "ts": round(time.time(), 3), "audit_id": head["id"], "audit_hash": head["hash"], "entries": count, "key": crypto.key_fingerprint()}
    sig = crypto.sign(_canon(rec))
    cfg, sinks = config(conn), []
    if cfg["path"]:
        try:
            with open(cfg["path"], "a", encoding="utf-8") as f:
                f.write(json.dumps({"anchor": rec, "sig": sig}, sort_keys=True) + "\n")
                f.flush()
            sinks.append(f"file {cfg['path']}")
        except OSError as e:
            sinks.append(f"file failed: {e.strerror or e}"[:80])
    if cfg["webhook"]:
        try:
            notify.check_url(cfg["webhook"])
            body = json.dumps({"type": "aegis.audit_anchor", "anchor": rec, "signature": sig, "public_key": crypto.public_key_pem()}).encode()
            with urllib.request.urlopen(urllib.request.Request(cfg["webhook"], body, {"Content-Type": "application/json"}), timeout=8) as r:
                sinks.append(f"webhook HTTP {r.status}")
        except Exception as e:  # a failing destination must not stop the anchor being recorded in the database
            sinks.append(f"webhook failed: {e}"[:100])
    conn.execute("INSERT INTO audit_anchors (seq, ts, audit_id, audit_hash, entries, payload, sig, sinks) VALUES (?,?,?,?,?,?,?,?)",
                 (rec["seq"], rec["ts"], rec["audit_id"], rec["audit_hash"], count, json.dumps(rec, sort_keys=True), sig, "; ".join(sinks)))
    conn.commit()
    audit.log("admin.audit_anchored", "info", f"anchor {rec['seq']} at entry {rec['audit_id']}: {', '.join(sinks) or 'database only'}", by, conn=conn)
    return {**rec, "sig": sig, "sinks": sinks}


def listing(conn, limit: int = 30) -> list:
    return [{"seq": r["seq"], "ts": r["ts"], "audit_id": r["audit_id"], "audit_hash": r["audit_hash"], "entries": r["entries"], "sinks": r["sinks"]}
            for r in db.rows(conn, "SELECT * FROM audit_anchors ORDER BY seq DESC LIMIT ?", (limit,))]


def verify(conn) -> dict:
    """Check the whole trail against every anchor. `problems` is empty when everything agrees."""
    problems: list = []
    chain = audit.verify_chain(conn, full=True)
    if not chain["ok"]:
        problems.append(f"The hash chain is broken at entry {chain['broken_id']}.")
    anchors = db.rows(conn, "SELECT * FROM audit_anchors ORDER BY seq")
    max_id = conn.execute("SELECT COALESCE(MAX(id), 0) FROM audit").fetchone()[0]
    for a in anchors:
        rec = json.loads(a["payload"])
        if not crypto.verify(_canon(rec), a["sig"]):
            problems.append(f"Anchor {a['seq']}: the signature does not verify, so the record was altered.")
            continue
        if a["audit_id"] > max_id:
            problems.append(f"Anchor {a['seq']} records entry {a['audit_id']}, but the trail now ends at {max_id}: entries were removed from the end.")
            continue
        row = db.one(conn, "SELECT hash FROM audit WHERE id=?", (a["audit_id"],))
        if not row:
            problems.append(f"Anchor {a['seq']}: entry {a['audit_id']} is missing from the trail.")
        elif row["hash"] != a["audit_hash"]:
            problems.append(f"Anchor {a['seq']}: entry {a['audit_id']} no longer has the hash that was recorded, so it or an earlier entry was changed.")
    cfg = config(conn)
    outside = None
    if cfg["path"]:
        try:
            lines = [json.loads(x) for x in Path(cfg["path"]).read_text(encoding="utf-8").splitlines() if x.strip()]
            by_seq = {x["anchor"]["seq"]: x for x in lines}
            outside = len(lines)
            mine = {a["seq"]: a for a in anchors}
            for seq, x in by_seq.items():
                if not crypto.verify(_canon(x["anchor"]), x["sig"]):
                    problems.append(f"Anchor file, record {seq}: the signature does not verify.")
                elif seq not in mine:
                    problems.append(f"Anchor {seq} is in the anchor file but not in the database: a database row was deleted.")
                elif mine[seq]["audit_hash"] != x["anchor"]["audit_hash"] or mine[seq]["audit_id"] != x["anchor"]["audit_id"]:
                    problems.append(f"Anchor {seq} differs between the database and the anchor file.")
            for seq in mine:
                if seq not in by_seq and f"file {cfg['path']}" in (mine[seq]["sinks"] or ""):
                    problems.append(f"Anchor {seq} was written to the anchor file but is no longer there.")
        except (OSError, ValueError, KeyError):
            problems.append("The anchor file cannot be read, so it could not be compared with the database.")
    last = anchors[-1] if anchors else None
    return {"ok": not problems, "problems": problems, "anchors": len(anchors), "outside_records": outside, "chain_ok": chain["ok"], "entries": chain["count"],
            "last_anchor": last["ts"] if last else None, "configured": bool(cfg["path"] or cfg["webhook"])}
