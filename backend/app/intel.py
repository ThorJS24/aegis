"""VirusTotal hash lookups, done by the server so the key never reaches a browser. The key, the allowance and the call log are in integrations.py.

Only a hash leaves the server; no file is uploaded. Answers are cached (a found hash for a day, an unknown one for an hour) and a cached
answer costs nothing, so repeat views and reports never spend the allowance.
"""
import json
import time
import urllib.error
import urllib.request

from . import db, integrations
from .integrations import LookupError_

HOST = "https://www.virustotal.com/api/v3/files/"
TTL_FOUND, TTL_MISSING = 24 * 3600, 3600


def valid(h: str) -> str:
    return integrations.valid_hash(h)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None  # never follow a redirect with the key attached


def _fetch(h: str, key: str) -> tuple[int, dict]:
    """One live call. Returns (http status, parsed body). Replaced in tests."""
    req = urllib.request.Request(HOST + h, headers={"x-apikey": key, "accept": "application/json", "User-Agent": "aegis/1.0"})
    try:
        with urllib.request.build_opener(_NoRedirect).open(req, timeout=10) as r:
            return r.status, json.loads(r.read(2_000_000) or b"{}")
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read(100_000) or b"{}")
        except ValueError:
            body = {}
        return e.code, body
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
        raise LookupError_("VirusTotal could not be reached from the server. Check its internet access and try again.", 502) from e


def _summarise(h: str, body: dict) -> dict:
    a = (body.get("data") or {}).get("attributes") or {}
    st = a.get("last_analysis_stats") or {}
    flagged = int(st.get("malicious", 0)) + int(st.get("suspicious", 0))
    total = sum(int(st.get(k, 0)) for k in ("malicious", "suspicious", "undetected", "harmless"))
    results = a.get("last_analysis_results") or {}
    vendors = sorted(({"engine": e, "result": (r or {}).get("result")} for e, r in results.items() if (r or {}).get("category") in ("malicious", "suspicious") and (r or {}).get("result")), key=lambda x: x["engine"].lower())
    cls = a.get("popular_threat_classification") or {}
    return {
        "found": True, "hash": h, "sha256": a.get("sha256"), "sha1": a.get("sha1"), "md5": a.get("md5"),
        "detections": flagged, "engines": total, "stats": {k: int(v) for k, v in st.items() if isinstance(v, int)},
        "label": cls.get("suggested_threat_label"), "names": [n.get("value") for n in (cls.get("popular_threat_name") or [])[:5] if n.get("value")],
        "type": a.get("type_description"), "size": a.get("size"), "file_names": (a.get("names") or [])[:5],
        "first_seen": a.get("first_submission_date"), "last_analysis": a.get("last_analysis_date"), "tags": (a.get("tags") or [])[:10],
        "vendors": vendors[:15], "vendors_total": len(vendors), "link": "https://www.virustotal.com/gui/file/" + (a.get("sha256") or h),
    }


def lookup(conn, h: str, refresh: bool = False) -> dict:
    """The summary for one hash. {"configured": False} when there is no key, so the page can fall back to typed-in numbers."""
    h = valid(h)
    key, _ = integrations.api_key(conn, "virustotal")
    if not key:
        return {"configured": False, "hash": h, "link": "https://www.virustotal.com/gui/file/" + h}
    now = time.time()
    row = db.one(conn, "SELECT ts, payload FROM hash_lookups WHERE hash=?", (h,))
    if row and not refresh:
        out = json.loads(row["payload"])
        if now - row["ts"] < (TTL_FOUND if out.get("found") else TTL_MISSING):
            return {**out, "configured": True, "cached": True, "fetched": row["ts"]}
    cid = integrations.begin_call(conn, "virustotal", "lookup")
    try:
        code, body = _fetch(h, key)
    except LookupError_ as e:
        integrations.end_call(conn, cid, False, int((time.time() - now) * 1000), str(e))
        raise
    ms = int((time.time() - now) * 1000)
    ok = code in (200, 404)
    integrations.end_call(conn, cid, ok, ms, "ok" if code == 200 else "not found" if code == 404 else f"answered {code}")
    if code == 404:
        out = {"found": False, "hash": h, "link": "https://www.virustotal.com/gui/file/" + h}
    elif code == 200:
        out = _summarise(h, body)
    elif code in (401, 403):
        raise LookupError_("VirusTotal rejected the API key. Replace it in Settings, Integrations.", 502)
    elif code == 429:
        raise LookupError_("VirusTotal says its own limit was reached. Try again in a minute.", 429)
    else:
        raise LookupError_(f"VirusTotal answered with an error ({code}).", 502)
    conn.execute("INSERT OR REPLACE INTO hash_lookups (hash, ts, payload) VALUES (?,?,?)", (h, now, json.dumps(out)))
    conn.commit()
    return {**out, "configured": True, "cached": False, "fetched": now}


def cached(conn, h: str) -> dict | None:
    """The stored answer for a hash, without ever calling out (used by reports)."""
    row = db.one(conn, "SELECT ts, payload FROM hash_lookups WHERE hash=?", (h.lower(),))
    return {**json.loads(row["payload"]), "fetched": row["ts"]} if row else None
