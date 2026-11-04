"""Registers (generic), record history and the ISO 27001 Statement of Applicability."""
import csv
import io
import time

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field

from . import audit, db, engine, frameworks, kb, registers, soa_data
from .security import actor, ip_of, require

router = APIRouter(prefix="/api", tags=["registers"])


def _spec(name: str) -> dict:
    spec = registers.REGISTERS.get(name)
    if not spec:
        raise HTTPException(404, "No such register.")
    return spec


def _public(name: str, spec: dict) -> dict:
    return {"name": name, "title": spec["title"], "sub": spec["sub"], "icon": spec["icon"], "columns": spec["columns"],
            "fields": [{k: v for k, v in f.items()} for f in spec["fields"]]}


def _row(spec, r: dict) -> dict:
    r = dict(r)
    r["calc"] = spec["calc"](r)
    return r


@router.get("/registers")
def list_registers(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    out = []
    for name, spec in registers.REGISTERS.items():
        n = conn.execute(f"SELECT COUNT(*) FROM reg_{name}").fetchone()[0]
        gaps = sum(1 for r in db.rows(conn, f"SELECT * FROM reg_{name} LIMIT 2000") if spec["calc"](r)["state"] == "gap")
        out.append({**_public(name, spec), "count": n, "gaps": gaps})
    return {"registers": out, "lookups": registers.lookups(conn)}


@router.get("/registers/{name}")
def get_register(name: str, q: str = "", user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    spec = _spec(name)
    rows = [_row(spec, r) for r in db.rows(conn, f"SELECT * FROM reg_{name} ORDER BY id DESC LIMIT 2000")]
    if q:
        ql = q.lower()
        rows = [r for r in rows if ql in " ".join(str(v) for v in r.values() if isinstance(v, str)).lower()]
    summary = {}
    if name == "fair":
        summary["total_ale"] = sum(r["calc"]["annual_loss_expectancy"] for r in rows)
    if name == "breaches":
        summary["late_certin"] = sum(1 for r in rows if any("CERT-In" in f for f in r["calc"]["flags"]))
    return {**_public(name, spec), "rows": rows, "summary": summary, "lookups": registers.lookups(conn)}


def _lookup_ok(conn, spec, data):
    look = registers.lookups(conn)
    for f in spec["fields"]:
        if f["type"] == "lookup" and data.get(f["key"]):
            if data[f["key"]] not in {o["value"] for o in look[f["lookup"]]}:
                raise ValueError(f"{f['label']} is not one of the known {f['lookup']}.")


@router.post("/registers/{name}")
def add_row(name: str, body: dict, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    spec = _spec(name)
    try:
        data = registers.clean(spec, body)
        _lookup_ok(conn, spec, data)
    except ValueError as e:
        raise HTTPException(422, str(e))
    now = time.time()
    cols = list(data)
    cur = conn.execute(f"INSERT INTO reg_{name} ({', '.join(cols)}, created, updated, by) VALUES ({', '.join('?' * len(cols))}, ?, ?, ?)", (*data.values(), now, now, actor(user)))
    registers.history(conn, f"reg_{name}", cur.lastrowid, actor(user), "created", None, data)
    conn.commit()
    audit.log(f"framework.{name}_added", "low", f"{spec['title']} record {cur.lastrowid}", actor(user), ip_of(request), conn=conn)
    return {"id": cur.lastrowid}


@router.put("/registers/{name}/{rid}")
def put_row(name: str, rid: int, body: dict, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    spec = _spec(name)
    old = db.one(conn, f"SELECT * FROM reg_{name} WHERE id=?", (rid,))
    if not old:
        raise HTTPException(404, "No such record.")
    try:
        data = registers.clean(spec, body, old)
        _lookup_ok(conn, spec, data)
    except ValueError as e:
        raise HTTPException(422, str(e))
    conn.execute(f"UPDATE reg_{name} SET {', '.join(f'{k}=?' for k in data)}, updated=?, by=? WHERE id=?", (*data.values(), time.time(), actor(user), rid))
    changed = {k: v for k, v in data.items() if old.get(k) != v}
    registers.history(conn, f"reg_{name}", rid, actor(user), "updated", {k: old.get(k) for k in changed}, changed)
    conn.commit()
    audit.log(f"framework.{name}_updated", "low", f"{spec['title']} record {rid}: {', '.join(changed) or 'no change'}", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


@router.delete("/registers/{name}/{rid}")
def del_row(name: str, rid: int, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    spec = _spec(name)
    old = db.one(conn, f"SELECT * FROM reg_{name} WHERE id=?", (rid,))
    if not old:
        raise HTTPException(404, "No such record.")
    conn.execute(f"DELETE FROM reg_{name} WHERE id=?", (rid,))
    registers.history(conn, f"reg_{name}", rid, actor(user), "deleted", old, None)  # the history survives the record
    conn.commit()
    audit.log(f"framework.{name}_deleted", "medium", f"{spec['title']} record {rid}", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


@router.get("/history")
def record_history(tbl: str, rid: int, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    if not (tbl.startswith("reg_") and tbl[4:] in registers.REGISTERS):
        raise HTTPException(404, "No history for that record type.")
    return db.rows(conn, "SELECT ts, actor, action, before, after FROM history WHERE tbl=? AND rid=? ORDER BY id DESC LIMIT 100", (tbl, rid))


# ------------------------------------------------------------------ Statement of Applicability
class SoaIn(BaseModel):
    applicable: bool
    justification: str = Field(default="", max_length=500)


def _soa(conn) -> list:
    org = engine.get_org(conn)
    levels = engine.get_levels(conn)
    applicable_ctrl = engine.applicable_control_ids(org["tags"]) if org else set()
    by_ref: dict = {}
    for c in kb.CONTROLS:
        for ref in frameworks.iso_refs(c["iso"]):
            by_ref.setdefault(ref, []).append(c)
    saved = {r["ref"]: r for r in db.rows(conn, "SELECT * FROM soa")}
    out = []
    for a in soa_data.all_controls():
        ctrls = by_ref.get(a["ref"], [])
        live = [c for c in ctrls if c["id"] in applicable_ctrl]
        lv = [levels.get(c["id"]) for c in live if levels.get(c["id"]) is not None]
        best = max(lv) if lv else None
        state = "no_control" if not ctrls else "not_assessed" if best is None else "implemented" if best >= 3 else "partial" if best >= 1 else "not_in_place"
        s = saved.get(a["ref"])
        applicable = bool(s["applicable"]) if s else True
        out.append({**a, "controls": [{"id": c["id"], "title": c["title"], "level": levels.get(c["id"])} for c in live], "state": state, "applicable": applicable,
                    "justification": s["justification"] if s else "",
                    "needs_justification": (not applicable and not (s and s["justification"].strip())) or (applicable and state == "no_control" and not (s and s["justification"].strip()))})
    return out


@router.get("/soa")
def soa(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    rows = _soa(conn)
    return {"rows": rows, "summary": {"total": len(rows), "applicable": sum(1 for r in rows if r["applicable"]), "implemented": sum(1 for r in rows if r["applicable"] and r["state"] == "implemented"),
                                       "excluded": sum(1 for r in rows if not r["applicable"]), "needs_justification": sum(1 for r in rows if r["needs_justification"])},
            "note": "A Statement of Applicability lists every Annex A control, says whether it applies, why, and whether it is implemented. States are drawn from your control assessment through an indicative mapping."}


@router.put("/soa/{ref}")
def soa_put(ref: str, body: SoaIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    if ref not in {a["ref"] for a in soa_data.all_controls()}:
        raise HTTPException(404, "Unknown Annex A control.")
    if not body.applicable and not body.justification.strip():
        raise HTTPException(422, "Excluding a control needs a justification.")
    conn.execute("INSERT OR REPLACE INTO soa (ref, applicable, justification, updated, by) VALUES (?,?,?,?,?)", (ref, int(body.applicable), body.justification.strip(), time.time(), actor(user)))
    conn.commit()
    audit.log("framework.soa_updated", "low", f"{ref} applicable={body.applicable}", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


@router.get("/soa.csv")
def soa_csv(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Control", "Title", "Theme", "Applicable", "Implementation", "Aegis controls", "Justification"])
    neutral = lambda v: ("'" + v) if v[:1] in "=+-@" else v  # spreadsheet formula injection
    for r in _soa(conn):
        w.writerow([r["ref"], r["title"], r["theme_name"], "Yes" if r["applicable"] else "No", r["state"].replace("_", " "), "; ".join(c["id"] for c in r["controls"]), neutral(r["justification"])])
    return Response(buf.getvalue(), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": "attachment; filename=statement-of-applicability.csv"})
