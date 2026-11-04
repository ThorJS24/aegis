"""Read-only introspection that feeds the Architecture explorer: the live database schema and the API surface.

Nothing here changes state. Schema comes from the running database (SQLite PRAGMAs, or the DDL on PostgreSQL), the API map from
FastAPI's own route table, so the diagrams cannot drift from the code.
"""
import re
import time

from fastapi import APIRouter, Depends, HTTPException, Request

from . import db, shield, vulns
from .security import require

router = APIRouter(prefix="/api/explain", tags=["explain"])

# Which part of the product a table belongs to (drives colour and grouping in the diagram). Unlisted tables fall under "Other".
DOMAINS = {
    "Identity": ["users", "sessions", "backup_codes", "passkeys", "sso_identities", "challenges", "api_tokens"],
    "Risk and controls": ["org", "answers", "risk_overrides", "treatments", "exceptions", "soa", "snapshots", "checks", "evidence", "tasks", "policies", "policy_acks", "continuity", "awareness"],
    "Detection": ["events", "alerts", "incidents", "incident_comments", "incident_files", "custom_rules", "playbooks", "playbook_runs", "intel_ips", "blocked_ips", "nonces", "model_drift", "selfchecks"],
    "Assets and network": ["assets", "devices", "network_nodes", "network_edges", "vendors", "software", "cve_cache", "vuln_status"],
    "Privacy and legal": ["ropa", "dsr", "legal_reviews"],
    "Platform": ["audit", "audit_state", "settings", "report_schedules", "report_log", "webhooks", "webhook_log", "files", "record_history", "live_events", "presence", "history"],
}
# Links the code follows but the database does not enforce (no FOREIGN KEY), shown dashed so the diagram tells the truth about it.
LOGICAL = [
    ("alerts", "incident_id", "incidents", "id"), ("alerts", "risk_id", "risk_overrides", "risk_id"), ("network_edges", "src", "network_nodes", "id"),
    ("network_edges", "dst", "network_nodes", "id"), ("policy_acks", "policy_key", "policies", "key"), ("playbook_runs", "alert_id", "alerts", "id"),
    ("playbook_runs", "playbook_id", "playbooks", "id"), ("webhook_log", "hook_id", "webhooks", "id"), ("report_log", "schedule_id", "report_schedules", "id"),
    ("treatments", "risk_id", "risk_overrides", "risk_id"), ("answers", "control_id", "soa", "ref"),
]
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _domain(table: str) -> str:
    for d, names in DOMAINS.items():
        if table in names:
            return d
    return "Registers" if table.startswith("reg_") else "Other"


def _split_top(body: str) -> list[str]:
    parts, depth, cur = [], 0, []
    for ch in body:
        depth += ch == "("
        depth -= ch == ")"
        if ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if "".join(cur).strip():
        parts.append("".join(cur).strip())
    return parts


def _from_ddl() -> dict:
    """PostgreSQL path: read the declared tables from the same DDL the app creates them with."""
    tables: dict = {}
    for m in re.finditer(r"CREATE TABLE IF NOT EXISTS (\w+) \((.*?)\)\s*;", db.SCHEMA + db._register_ddl(), re.S):
        name, cols, fks = m.group(1), [], []
        for part in _split_top(m.group(2)):
            if re.match(r"(PRIMARY|UNIQUE|FOREIGN|CHECK|CONSTRAINT)\b", part, re.I):
                continue
            tok = part.split()
            if len(tok) < 2:
                continue
            ref = re.search(r"REFERENCES (\w+)\((\w+)\)", part, re.I)
            cols.append({"name": tok[0], "type": tok[1].upper(), "pk": "PRIMARY KEY" in part.upper(), "notnull": "NOT NULL" in part.upper()})
            if ref:
                fks.append({"col": tok[0], "table": ref.group(1), "to": ref.group(2)})
        tables[name] = {"columns": cols, "fks": fks}
    return tables


def _from_sqlite(conn) -> dict:
    tables: dict = {}
    for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").fetchall():
        name = r[0]
        if not _IDENT.match(name):
            continue
        cols = [{"name": c[1], "type": (c[2] or "TEXT").upper(), "pk": bool(c[5]), "notnull": bool(c[3])} for c in conn.execute(f"PRAGMA table_info({name})").fetchall()]
        fks = [{"col": f[3], "table": f[2], "to": f[4] or "id"} for f in conn.execute(f"PRAGMA foreign_key_list({name})").fetchall()]
        tables[name] = {"columns": cols, "fks": fks}
    return tables


@router.get("/schema")
def schema(user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    raw = _from_ddl() if db.IS_PG else _from_sqlite(conn)
    out = []
    for name, t in sorted(raw.items()):
        try:
            n = conn.execute(f"SELECT COUNT(*) FROM {name}").fetchone()[0]  # name came from the catalogue and is checked against a strict pattern
        except Exception:
            n = None
        out.append({"name": name, "domain": _domain(name), "rows": n, "columns": t["columns"], "fks": t["fks"]})
    present = {t["name"] for t in out}
    logical = [{"from": a, "col": ac, "to": b, "to_col": bc} for a, ac, b, bc in LOGICAL if a in present and b in present]
    return {"backend": db.BACKEND, "tables": out, "logical": logical, "domains": list(DOMAINS) + ["Registers", "Other"]}


def _role_of(route) -> str:
    """The minimum role a route demands, read from the `require(...)` dependency closure. 'public' if none."""
    stack = list(getattr(route.dependant, "dependencies", []))
    best, seen = None, False
    while stack:
        d = stack.pop()
        stack.extend(d.dependencies)
        fn = d.call
        if getattr(fn, "__qualname__", "").startswith("require.") and fn.__closure__:
            for cell in fn.__closure__:
                v = cell.cell_contents
                if isinstance(v, str) and v in ("viewer", "analyst", "admin"):
                    rank = {"viewer": 1, "analyst": 2, "admin": 3}[v]
                    best = v if best is None or rank > {"viewer": 1, "analyst": 2, "admin": 3}[best] else best
                    seen = True
    return best if seen else "public"


def _schema_name(ref: dict | None) -> str | None:
    if not ref:
        return None
    if "$ref" in ref:
        return ref["$ref"].rsplit("/", 1)[-1]
    if ref.get("type") == "array" and "items" in ref:
        n = _schema_name(ref["items"])
        return f"{n}[]" if n else "array"
    return ref.get("type")


def _walk(routes):
    """Every APIRoute, including those inside included routers (newer FastAPI nests them instead of flattening)."""
    for r in routes:
        inner = getattr(r, "original_router", None)
        if inner is not None:
            yield from _walk(inner.routes)
        elif hasattr(r, "dependant") and hasattr(r, "methods"):
            yield r


@router.get("/api")
def api_map(request: Request, user=Depends(require("analyst"))):
    spec = request.app.openapi()
    comps = spec.get("components", {}).get("schemas", {})
    roles = {}
    for r in _walk(request.app.routes):
        for m in r.methods or ():
            roles[(m, r.path)] = _role_of(r)
    eps = []
    for path, ops in spec.get("paths", {}).items():
        if not path.startswith("/api/"):
            continue
        for method, op in ops.items():
            if method.upper() not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                continue
            body = (op.get("requestBody", {}).get("content", {}).get("application/json", {}) or {}).get("schema")
            fields = []
            if body and "$ref" in body:
                comp = comps.get(body["$ref"].rsplit("/", 1)[-1], {})
                req = set(comp.get("required", []))
                fields = [{"name": k, "type": _schema_name(v) or ("enum" if "enum" in v else "any"), "required": k in req} for k, v in list(comp.get("properties", {}).items())[:14]]
            ok = next((v for c, v in op.get("responses", {}).items() if c.startswith("2")), {})
            rschema = (ok.get("content", {}).get("application/json", {}) or {}).get("schema")
            resp = _schema_name(rschema)
            target = rschema.get("items", rschema) if rschema and rschema.get("type") == "array" else rschema
            rcomp = comps.get(target["$ref"].rsplit("/", 1)[-1], {}) if target and "$ref" in target else {}
            rfields = [{"name": k, "type": _schema_name(v) or ("enum" if "enum" in v else "any")} for k, v in list(rcomp.get("properties", {}).items())[:14]]
            params = [{"name": p["name"], "in": p["in"], "required": p.get("required", False)} for p in op.get("parameters", [])]
            tag = (op.get("tags") or ["other"])[0]
            eps.append({"method": method.upper(), "path": path, "group": path.split("/")[2] if path.count("/") >= 2 else "", "tag": tag, "summary": op.get("summary", ""),
                        "role": roles.get((method.upper(), path), "public"), "body": _schema_name(body), "fields": fields, "params": params, "response": resp, "response_fields": rfields})
    eps.sort(key=lambda e: (e["group"], e["path"], e["method"]))
    return {"title": spec.get("info", {}).get("title", "API"), "count": len(eps), "endpoints": eps}


@router.get("/cve")
def cve(vendor: str, product: str, version: str, user=Depends(require("analyst")), conn=Depends(db.get_conn)):
    """Known vulnerabilities for one component of a device, through the same cached NVD client as the Vulnerabilities page.
    Read-only apart from the cache; analysts only because it can make an outbound call."""
    v, p, ver = vendor.strip().lower(), product.strip().lower(), version.strip().lower()
    if not vulns.valid(v, p, ver):
        raise HTTPException(422, "Vendor, product and version may contain only letters, digits and . _ + ~ -")
    res = vulns.lookup(conn, v, p, ver)
    top = res["cves"][:8]
    return {"total": res["total"], "cached": res["cached"], "error": res["error"], "cves": [{k: c[k] for k in ("id", "score", "severity", "published", "summary")} for c in top]}


@router.get("/openapi")
def openapi_export(request: Request, user=Depends(require("analyst"))):
    """The OpenAPI document for the /api surface, for importing into other tools. Same audience as the API map."""
    spec = request.app.openapi()
    return {**spec, "paths": {p: v for p, v in spec.get("paths", {}).items() if p.startswith("/api/")}}


@router.get("/live")
def live(user=Depends(require("analyst"))):
    """Gauges for the Tech stack map: shield counters (this worker), the event write queue, and how many pages are listening."""
    from . import siem

    return {"ts": time.time(), "shield": dict(shield.COUNTS), "queue": siem._q.qsize(), "queue_max": siem._q.maxsize, "stream": getattr(shield, "STREAMS", 0)}
