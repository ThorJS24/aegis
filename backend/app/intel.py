"""Hash lookups against VirusTotal, done by the server so the key never reaches a browser.

- The key lives sealed (AES-256-GCM) in the settings table, or in VIRUSTOTAL_API_KEY. No endpoint ever returns it, and it is only sent to
  www.virustotal.com (the host is fixed, redirects are not followed).
- Only a hash leaves the server. No file is uploaded.
- Answers are cached (a found hash for a day, an unknown one for an hour) and live calls are rate limited, because the free key allows
  4 lookups a minute and 500 a day. A cached answer costs nothing, so repeat views and reports never spend the allowance.
"""
import json
import os
import re
import time
import urllib.error
import urllib.request

from . import crypto, db

HOST = "https://www.virustotal.com/api/v3/files/"
KEY = "intel_vt"
HASH = re.compile(r"^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$")
TTL_FOUND, TTL_MISSING = 24 * 3600, 3600
PER_MINUTE = int(os.environ.get("VIRUSTOTAL_PER_MINUTE", "4"))
PER_DAY = int(os.environ.get("VIRUSTOTAL_PER_DAY", "500"))


class LookupError_(Exception):
    def __init__(self, message: str, status: int = 502):
        super().__init__(message)
        self.status = status


def valid(h: str) -> str:
    h = (h or "").strip().lower()
    if not HASH.match(h):
        raise LookupError_("That is not a 32, 40 or 64 digit hex hash.", 422)
    return h


# ---------------------------------------------------------------- the key
def _stored(conn) -> str:
    row = conn.execute("SELECT value FROM settings WHERE key=?", (KEY,)).fetchone()
    return (json.loads(row["value"]) if row else {}).get("api_key", "")


def _api_key(conn) -> str:
    env = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
    if env:
        return env
    sealed = _stored(conn)
    return crypto.unseal(sealed, b"intel").decode() if sealed else ""


def status(conn) -> dict:
    env = bool(os.environ.get("VIRUSTOTAL_API_KEY", "").strip())
    return {"configured": env or bool(_stored(conn)), "from_environment": env, "provider": "VirusTotal", "per_minute": PER_MINUTE, "per_day": PER_DAY}


def set_key(conn, api_key: str) -> None:
    k = api_key.strip()
    if k and not re.fullmatch(r"[0-9a-fA-F]{64}", k):
        raise ValueError("A VirusTotal API key is 64 hex characters. Copy it from your VirusTotal profile.")
    if not k:
        conn.execute("DELETE FROM settings WHERE key=?", (KEY,))
    else:
        conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?,?)", (KEY, json.dumps({"api_key": crypto.seal(k.encode(), b"intel")})))
    conn.commit()


# ---------------------------------------------------------------- the call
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


def _allowance(conn) -> None:
    now = time.time()
    conn.execute("DELETE FROM lookup_calls WHERE ts < ?", (now - 86400,))
    minute = db.one(conn, "SELECT COUNT(*) AS n, MIN(ts) AS first FROM lookup_calls WHERE ts > ?", (now - 60,))
    if minute["n"] >= PER_MINUTE:
        raise LookupError_(f"The server has used its {PER_MINUTE} VirusTotal lookups for this minute. Try again in {int(60 - (now - minute['first'])) + 1} seconds; a hash already looked up is answered from the cache.", 429)
    day = db.one(conn, "SELECT COUNT(*) AS n FROM lookup_calls")
    if day["n"] >= PER_DAY:
        raise LookupError_(f"The day's {PER_DAY} VirusTotal lookups are used. Cached answers still work; new hashes can be looked up tomorrow.", 429)
    conn.execute("INSERT INTO lookup_calls (ts) VALUES (?)", (now,))
    conn.commit()


def lookup(conn, h: str, refresh: bool = False) -> dict:
    """The summary for one hash. {"configured": False} when there is no key, so the page can fall back to typed-in numbers."""
    h = valid(h)
    key = _api_key(conn)
    if not key:
        return {"configured": False, "hash": h, "link": "https://www.virustotal.com/gui/file/" + h}
    now = time.time()
    row = db.one(conn, "SELECT ts, payload FROM hash_lookups WHERE hash=?", (h,))
    if row and not refresh:
        out = json.loads(row["payload"])
        if now - row["ts"] < (TTL_FOUND if out.get("found") else TTL_MISSING):
            return {**out, "configured": True, "cached": True, "fetched": row["ts"]}
    _allowance(conn)
    code, body = _fetch(h, key)
    if code == 404:
        out = {"found": False, "hash": h, "link": "https://www.virustotal.com/gui/file/" + h}
    elif code == 200:
        out = _summarise(h, body)
    elif code in (401, 403):
        raise LookupError_("VirusTotal rejected the API key. Check it in Settings.", 502)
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
