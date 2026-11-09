"""Case workspaces: one place that groups an incident, its files and ClamAV results, the hash lookup, the lab and the legal clocks.

A case is created from a malware template (WannaCry, Emotet, Mirai, or any other sample). Starting it sends that case's synthetic events to
the SIEM, so the detection rules fire for real, an alert is raised and an incident opens with its CERT-In and DPDP clocks. The lab on the
case page then keeps its state here (it survives a reload or another browser), and every lab action that changed something, and every
objective met, is written to the case timeline, which the incident page shows too.

The objective definitions live with the lesson content in the front end; the server stores which ones are met and when.
"""
import json
import time

from . import audit, db, demo_samples, siem

MAX_LAB = 96 * 1024
MAX_OBJECTIVES = 40


def _loads(text, default):
    try:
        return json.loads(text) if text else default
    except ValueError:
        return default


def create(conn, kind: str, title: str, by: str) -> int:
    if kind not in demo_samples.KINDS:
        raise ValueError("Unknown case type.")
    title = (title or "").strip()[:120] or f"{demo_samples.KINDS[kind]} case"
    cur = conn.execute("INSERT INTO cases (kind,title,created,by) VALUES (?,?,?,?)", (kind, title, time.time(), by))
    cid = cur.lastrowid
    host, _ = demo_samples.lab_host(kind, cid)
    conn.execute("UPDATE cases SET host=? WHERE id=?", (host, cid))
    conn.commit()
    note(conn, cid, "case", f"Case opened from the {demo_samples.KINDS[kind]} template.", by=by)
    return cid


def note(conn, cid: int, kind: str, text: str, sh: str = "", by: str = "", ts: float | None = None) -> None:
    conn.execute("INSERT INTO case_actions (case_id,ts,kind,text,sh,by) VALUES (?,?,?,?,?,?)", (cid, ts or time.time(), kind, text[:600], sh[:8], by[:60]))
    conn.commit()


def _wait_for_alert(conn, rule: str, host: str, ip: str, timeout: float = 10.0):
    """Events are written by a background writer (possibly on another worker), so look for the alert for a few seconds."""
    end = time.time() + timeout
    while True:
        row = db.one(conn, "SELECT id, incident_id, status FROM alerts WHERE rule=? AND sim=1 AND entity IN (?,?) ORDER BY id DESC LIMIT 1", (rule, host, ip))
        if row or time.time() > end:
            return row
        siem.drain(1.0)
        time.sleep(0.15)
        conn.commit()  # end the read transaction so the next look sees rows other connections have written


def start(conn, case: dict, by: str) -> dict:
    """Send the case's events to the SIEM and attach the incident they open."""
    if case["incident_id"]:
        raise ValueError("This case already has an incident.")
    kind, cid = case["kind"], case["id"]
    host, ip = demo_samples.lab_host(kind, cid)
    events = demo_samples.scenario(kind, cid)
    for e in events:
        siem.ingest(sim=1, **e)
    siem.drain(20.0)
    rule = demo_samples.SCENARIO_RULE[kind]
    alert = _wait_for_alert(conn, rule, host, ip)
    if not alert:
        raise RuntimeError("The events were sent but no alert appeared yet. Try the page again in a few seconds.")
    inc = alert["incident_id"] or siem.escalate(conn, alert["id"])
    conn.execute("UPDATE cases SET incident_id=? WHERE id=?", (inc, cid))
    conn.commit()
    note(conn, cid, "siem", f"{len(events)} events sent to the SIEM from {host}. Rule {rule} fired and opened incident #{inc}.", by=by)
    audit.log("case.started", "info", f"case {cid} ({kind}): {len(events)} synthetic events, incident #{inc}", by, "", conn=conn)
    return {"incident_id": inc, "events": len(events), "rule": rule}


def record_lab(conn, case: dict, by: str, *, sh: str, command: str, world: dict | None, done: dict, detections: list) -> dict:
    """One lab command that changed something (or a detection). Stores the world, notes new objectives, and raises a detection event."""
    cid = case["id"]
    if world is not None:
        blob = json.dumps(world, separators=(",", ":"))
        if len(blob) > MAX_LAB:
            raise ValueError("The lab state is too large to save.")
        conn.execute("UPDATE cases SET lab=? WHERE id=?", (blob, cid))
    if command:
        note(conn, cid, "command", command[:300], sh=sh, by=by)
        siem.ingest("endpoint", "lab.command", 0, case["host"] or None, None, f"{case['host']}: {command[:200]}", {"case": cid, "sh": sh}, sim=1)
    old = _loads(case["objectives"], {})
    fresh = {k: v for k, v in done.items() if k not in old}
    merged = dict(old)
    for k, label in list(fresh.items())[:MAX_OBJECTIVES]:
        merged[k] = {"ts": time.time(), "label": str(label)[:160]}
        note(conn, cid, "objective", f"Objective met: {str(label)[:160]}", by=by)
    gone = [k for k in old if k not in done]
    for k in gone:  # a step that was undone in the lab (for example the adapter was switched back on)
        merged.pop(k, None)
    conn.execute("UPDATE cases SET objectives=? WHERE id=?", (json.dumps(merged), cid))
    conn.commit()
    for d in detections[:5]:
        sha = str(d.get("sha256", ""))[:64]
        siem.ingest("endpoint", "av.detected", 3, case["host"] or None, None, f"{case['host']}: scanner found {str(d.get('signature', ''))[:80]}",
                    {"name": str(d.get("name", ""))[:120], "signature": str(d.get("signature", ""))[:80], "sha256": sha, "case": cid}, sim=1)
        note(conn, cid, "siem", f"Scanner detection sent to the SIEM: {str(d.get('signature', ''))[:80]}.", by=by)
    return {"objectives": merged}


def reset_lab(conn, case: dict, by: str) -> None:
    conn.execute("UPDATE cases SET lab='', objectives='{}' WHERE id=?", (case["id"],))
    conn.commit()
    note(conn, case["id"], "case", "The lab was reset to its starting state.", by=by)


def get(conn, cid: int):
    return db.one(conn, "SELECT * FROM cases WHERE id=? AND deleted IS NULL", (cid,))


def listing(conn) -> list:
    out = []
    for r in db.rows(conn, "SELECT c.id,c.kind,c.title,c.status,c.incident_id,c.created,c.by,c.objectives,i.status AS incident_status,i.severity FROM cases c LEFT JOIN incidents i ON i.id=c.incident_id WHERE c.deleted IS NULL ORDER BY c.id DESC LIMIT 100"):
        r["objectives_done"] = len(_loads(r.pop("objectives"), {}))
        out.append(r)
    return out


def workspace(conn, case: dict) -> dict:
    """Everything the case page shows, in one answer."""
    inc = None
    timeline: list = []
    blocked: list = []
    if case["incident_id"]:
        inc = db.one(conn, "SELECT id,title,severity,status,ts_open,certin_deadline,dpdp_deadline,certin_reported,dpdp_reported,personal_data,assignee,rev FROM incidents WHERE id=? AND deleted IS NULL", (case["incident_id"],))
        if inc:
            inc["alerts"] = db.rows(conn, "SELECT id,ts,rule,title,severity,tactic,technique,summary FROM alerts WHERE incident_id=? ORDER BY ts", (inc["id"],))
            inc["files"] = db.rows(conn, "SELECT id,name,size,sha256,scanned,note,added,by FROM incident_files WHERE incident_id=? ORDER BY id", (inc["id"],))
            blocked = db.rows(conn, "SELECT id,name,size,sha256,signature,ts,by FROM blocked_uploads WHERE incident_id=? ORDER BY id", (inc["id"],))
            ids: list = []
            for a in db.rows(conn, "SELECT event_ids FROM alerts WHERE incident_id=?", (inc["id"],)):
                ids += json.loads(a["event_ids"])
            if ids:
                marks = ",".join("?" * len(ids))
                run: dict | None = None
                for e in db.rows(conn, f"SELECT id,ts,source,kind,msg FROM events WHERE id IN ({marks}) ORDER BY ts", ids):
                    if run and run["k"] == e["kind"] and e["ts"] - run["last"] < 120:  # 700 renames are one fact, not 700 lines
                        run["n"] += 1
                        run["last"] = e["ts"]
                        run["item"]["text"] = f"{run['first']} (and {run['n'] - 1} more like it; the alert's summary has the full count)"
                        continue
                    item = {"ts": e["ts"], "kind": "event", "text": e["msg"], "source": e["source"]}
                    timeline.append(item)
                    run = {"k": e["kind"], "n": 1, "last": e["ts"], "item": item, "first": e["msg"]}
    for a in db.rows(conn, "SELECT ts,kind,text,sh,by FROM case_actions WHERE case_id=? ORDER BY id", (case["id"],)):
        timeline.append({"ts": a["ts"], "kind": a["kind"], "text": a["text"], "sh": a["sh"], "by": a["by"]})
    for b in blocked:
        timeline.append({"ts": b["ts"], "kind": "upload", "text": f"Upload blocked by ClamAV: {b['name']} ({b['signature']}), sha256 {b['sha256'][:16]}", "by": b["by"]})
    timeline.sort(key=lambda t: t["ts"])
    return {
        "id": case["id"], "kind": case["kind"], "title": case["title"], "status": case["status"], "host": case["host"], "created": case["created"], "by": case["by"],
        "notes": case["notes"], "lab": _loads(case["lab"], None), "objectives": _loads(case["objectives"], {}),
        "incident": inc, "blocked": blocked, "timeline": timeline[-400:],
    }
