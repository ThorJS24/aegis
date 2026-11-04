"""Counsel review of the legal content.

The legal text in legal_data.json is drafted from public summaries. This module lets a qualified reviewer (a lawyer, or the organisation's
own counsel) go through it item by item and record a verdict. Each verdict stores a fingerprint of the exact text that was reviewed, so if the
text changes later the item shows "changed since review" instead of keeping an approval it no longer deserves.

What this does not do: it cannot check who the reviewer is. An administrator records the verdict on the reviewer's behalf, with the
reviewer's name and credentials as free text, and the application says so wherever it shows the result.
"""
import hashlib
import json
import time

from . import db, kb

OUTCOMES = ("approved", "changes_needed", "not_applicable")


def items() -> list:
    """Every reviewable item with a stable id and the text a reviewer needs to see."""
    out = []
    for x in kb.LAWS:
        out.append({"kind": "law", "id": x["id"], "title": f"{x['law']}, {x['ref']}", "text": x["obligation"], "source": x.get("source", ""),
                    "penalty": x.get("penalty", ""), "deadline": x.get("deadline", ""), "flag": "Verify" if x.get("verify") else "", "note": x.get("note", "")})
    for i, (q, a, src) in enumerate(kb._legal_content()["faq"]):
        out.append({"kind": "faq", "id": f"Q{i + 1}", "title": q, "text": a, "source": src, "penalty": "", "deadline": "", "flag": "", "note": ""})
    for k, rows in kb._legal_content()["exposure"].items():
        for i, (what, ref, pen, verify) in enumerate(rows):
            out.append({"kind": "exposure", "id": f"X-{k}-{i + 1}", "title": what, "text": pen, "source": ref, "penalty": pen, "deadline": "", "flag": "Verify" if verify else "", "note": ""})
    for it in out:
        it["fingerprint"] = hashlib.sha256(json.dumps([it["title"], it["text"], it["source"], it["penalty"], it["deadline"]], ensure_ascii=False).encode()).hexdigest()[:16]
    return out


def status(conn) -> dict:
    latest = {}
    for r in db.rows(conn, "SELECT * FROM legal_reviews ORDER BY id"):
        latest[(r["item_kind"], r["item_id"])] = r
    rows, counts = [], {"approved": 0, "changes_needed": 0, "not_applicable": 0, "stale": 0, "unreviewed": 0}
    for it in items():
        r = latest.get((it["kind"], it["id"]))
        if not r:
            st = "unreviewed"
        elif r["fingerprint"] != it["fingerprint"]:
            st = "stale"
        else:
            st = r["outcome"]
        counts[st] += 1
        rows.append({**it, "status": st, "review": {k: r[k] for k in ("reviewer", "outcome", "note", "ts", "recorded_by")} if r else None})
    reviewers = sorted({v["reviewer"] for v in latest.values()})
    return {"items": rows, "counts": counts, "total": len(rows), "reviewers": reviewers,
            "reviewed": counts["approved"] + counts["not_applicable"], "disclaimer": "Verdicts are recorded by an administrator on the named reviewer's behalf. The application cannot check the reviewer's identity or qualifications."}


def record(conn, kind: str, item_id: str, reviewer: str, outcome: str, note: str, recorded_by: str) -> dict:
    match = next((i for i in items() if i["kind"] == kind and i["id"] == item_id), None)
    if not match:
        raise KeyError(item_id)
    conn.execute("INSERT INTO legal_reviews (item_kind, item_id, fingerprint, reviewer, outcome, note, ts, recorded_by) VALUES (?,?,?,?,?,?,?,?)",
                 (kind, item_id, match["fingerprint"], reviewer, outcome, note, time.time(), recorded_by))
    conn.commit()
    return match


def headline(conn) -> str:
    """One honest sentence for the places that used to say 'Not yet reviewed by qualified counsel'."""
    st = status(conn)
    c, n = st["counts"], st["total"]
    if not st["reviewers"]:
        return kb.LEGAL_META["reviewed_by"]
    who = ", ".join(st["reviewers"])
    if c["approved"] + c["not_applicable"] == n:
        return f"All {n} items reviewed by {who} (recorded in the application; reviewer identity not verified)"
    open_ = n - c["approved"] - c["not_applicable"]
    return f"{n - open_} of {n} items reviewed by {who} (identity not verified); {open_} not yet reviewed, changed since review, or needing changes"


def csv_rows() -> list:
    head = ["Kind", "ID", "Item", "Text", "Source", "Penalty", "Deadline", "Drafter's flag", "Drafter's note", "Verdict (approved / changes needed / not applicable)", "Reviewer comments"]
    return [head] + [[i["kind"], i["id"], i["title"], i["text"], i["source"], i["penalty"], i["deadline"], i["flag"], i["note"], "", ""] for i in items()]
