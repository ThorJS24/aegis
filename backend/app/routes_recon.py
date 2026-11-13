"""Attack surface: domains you have proved you own, scans of them, and the results. See recon.py for what a scan does and why it is gated."""
import json
import time

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from . import audit, crypto, db, recon
from .security import actor, ip_of, require

router = APIRouter(prefix="/api/recon", tags=["recon"])


def _secret() -> bytes:
    return crypto.pepper()


def _domain(d: str) -> str:
    try:
        return recon.valid(d)
    except recon.Refused as e:
        raise HTTPException(422, str(e))


def _row(r, secret) -> dict:
    d = r["domain"]
    token = recon.token_for(d, secret)
    return {"domain": d, "verified": r["verified"], "method": r["method"] or None, "added": r["added"], "by": r["by"],
            "methods": {
                "dns": {"type": "TXT", "name": f"_aegis-verify.{d}", "value": token},
                "file": {"url": f"http(s)://{d}/{recon.FILE_PATH}", "content": token},
                "meta": {"tag": f'<meta name="{recon.META_NAME}" content="{token}">'},
            }}


@router.get("/domains")
def domains(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    s = _secret()
    return {"domains": [_row(r, s) for r in db.rows(conn, "SELECT * FROM recon_domains ORDER BY domain")],
            "demo_targets": [{"domain": d, "about": about} for d, about in recon.DEMO_TARGETS.items()]}


class DomainIn(BaseModel):
    domain: str = Field(max_length=253)


@router.post("/domains")
def add_domain(body: DomainIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    d = _domain(body.domain)
    if not db.one(conn, "SELECT 1 FROM recon_domains WHERE domain=?", (d,)):
        conn.execute("INSERT INTO recon_domains (domain, verified, added, by) VALUES (?,NULL,?,?)", (d, time.time(), actor(user)))
        conn.commit()
        audit.log("recon.domain_added", "info", f"{d} added to the attack-surface list, not yet verified", actor(user), ip_of(request), conn=conn)
    return _row(db.one(conn, "SELECT * FROM recon_domains WHERE domain=?", (d,)), _secret())


@router.post("/domains/{domain}/verify")
def verify_domain(domain: str, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    d = _domain(domain)
    if not db.one(conn, "SELECT 1 FROM recon_domains WHERE domain=?", (d,)):
        raise HTTPException(404, "Add the domain first.")
    method = recon.verify(d, _secret())
    if not method:
        raise HTTPException(422, "None of the three proofs were found: not the DNS record, not the file, not the meta tag. Publish one of them exactly as shown, then try again. "
                                  "DNS changes can take a few minutes to appear; a file or meta tag takes effect as soon as it is live.")
    conn.execute("UPDATE recon_domains SET verified=?, method=? WHERE domain=?", (time.time(), method, d))
    conn.commit()
    how = {"dns": "a DNS record", "file": "a file in the web root", "meta": "a meta tag on the homepage"}[method]
    audit.log("recon.domain_verified", "medium", f"control of {d} shown by {how}; full scans are now allowed", actor(user), ip_of(request), conn=conn)
    return _row(db.one(conn, "SELECT * FROM recon_domains WHERE domain=?", (d,)), _secret())


@router.delete("/domains/{domain}")
def remove_domain(domain: str, request: Request, user=Depends(require("admin")), conn=Depends(db.get_conn)):
    d = _domain(domain)
    conn.execute("DELETE FROM recon_domains WHERE domain=?", (d,))
    conn.commit()
    audit.log("recon.domain_removed", "info", f"{d} removed from the attack-surface list", actor(user), ip_of(request), conn=conn)
    return {"ok": True}


class ScanIn(BaseModel):
    domain: str = Field(max_length=253)
    mode: str = Field(default="passive", pattern="^(passive|full)$")
    paths: bool = True
    hosts: list[str] = Field(default_factory=list, max_length=recon.MAX_HOSTS)


def _save(st: dict) -> None:
    c = db.connect()
    try:
        c.execute("INSERT OR REPLACE INTO recon_scans (id, domain, mode, state, started, finished, by, error, result) VALUES (?,?,?,?,?,?,?,?,?)",
                  (st["id"], st["domain"], st["mode"], st["state"], st["started"], st["finished"], st["by"], st["error"], json.dumps(st["result"]) if st["result"] else None))
        c.commit()
    finally:
        c.close()


@router.post("/scan")
def scan(body: ScanIn, request: Request, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    d = _domain(body.domain)
    verified = bool(db.one(conn, "SELECT 1 FROM recon_domains WHERE domain=? AND verified IS NOT NULL", (d,)))
    try:
        sid = recon.start(d, body.mode == "full", body.paths, verified, actor(user), body.hosts, on_done=_save)
    except recon.Refused as e:
        raise HTTPException(403 if "prove" in str(e) or "verify" in str(e).lower() else 409, str(e))
    demo = d in recon.DEMO_TARGETS
    audit.log("recon.scan_started", "low" if body.mode == "passive" else "medium",
              f"{body.mode} scan of {d}" + (" (public demo target)" if demo else "") + (" with path discovery" if body.mode == "full" and body.paths else ""), actor(user), ip_of(request), conn=conn)
    return {"id": sid}


@router.get("/demo-targets")
def demo_targets(user=Depends(require("viewer"))):
    """Sites offered by their own operators for scanner testing, so a full scan can be tried without owning a domain."""
    return {"targets": [{"domain": d, "about": about} for d, about in recon.DEMO_TARGETS.items()]}


def _public(st: dict, with_result: bool) -> dict:
    out = {k: st.get(k) for k in ("id", "domain", "mode", "paths", "state", "stage", "progress", "started", "finished", "error")}
    out["summary"] = (st.get("result") or {}).get("summary")
    if with_result:
        out["result"] = st.get("result")
    return out


@router.get("/scans")
def scans(user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    live = {s["id"]: _public(s, False) for s in recon.SCANS.values()}
    for r in db.rows(conn, "SELECT id, domain, mode, state, started, finished, error, result FROM recon_scans ORDER BY started DESC LIMIT 30"):
        if r["id"] not in live:
            res = json.loads(r["result"]) if r["result"] else None
            live[r["id"]] = {"id": r["id"], "domain": r["domain"], "mode": r["mode"], "paths": None, "state": r["state"], "stage": "Done", "progress": 100, "started": r["started"], "finished": r["finished"],
                             "error": r["error"], "summary": (res or {}).get("summary")}
    return {"scans": sorted(live.values(), key=lambda s: -s["started"])[:30]}


@router.get("/scans/{sid}")
def one(sid: str, user=Depends(require("viewer")), conn=Depends(db.get_conn)):
    st = recon.SCANS.get(sid)
    if st:
        return _public(st, True)
    r = db.one(conn, "SELECT * FROM recon_scans WHERE id=?", (sid,))
    if not r:
        raise HTTPException(404, "No such scan.")
    return {"id": r["id"], "domain": r["domain"], "mode": r["mode"], "state": r["state"], "stage": "Done", "progress": 100, "started": r["started"], "finished": r["finished"], "error": r["error"],
            "summary": (json.loads(r["result"]) if r["result"] else {}).get("summary"), "result": json.loads(r["result"]) if r["result"] else None}


@router.post("/scans/{sid}/cancel")
def cancel(sid: str, user=Depends(require("analyst"))):
    st = recon.SCANS.get(sid)
    if not st or st["state"] != "running":
        raise HTTPException(404, "That scan is not running.")
    st["cancel"] = True
    return {"ok": True}
