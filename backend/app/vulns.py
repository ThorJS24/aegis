"""Vulnerability management: software inventory matched against the NIST National Vulnerability Database (NVD, CVE API 2.0).

Queries are made to one fixed host over HTTPS, never to a user-supplied address. Without an API key NVD allows 5 requests per rolling
30 seconds, so live calls are spaced and results are cached for 24 hours. If NVD is unreachable the last cached result is used.
"""
import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_TTL = 24 * 3600
MIN_GAP = 6.5  # seconds between live requests: stays under 5 per 30 s
MIN_GAP_KEYED = 0.7  # with a key: under 50 per 30 s
TOKEN = re.compile(r"^[a-z0-9][a-z0-9._+~-]{0,63}$")
_gap_lock = threading.Lock()
_last_call = [0.0]


def valid(vendor: str, product: str, version: str) -> bool:
    return all(TOKEN.match(x) for x in (vendor, product, version))


def cpe(vendor: str, product: str, version: str) -> str:
    return f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"


def fetch_nvd(url: str) -> dict:
    """The only network call. Tests replace this function. SECUREAPP_NVD_FIXTURE (a path to a recorded NVD response) makes it replay a file
    instead, so a browser test can exercise the whole scan flow offline and deterministically. Never set it in production."""
    fixture = os.environ.get("SECUREAPP_NVD_FIXTURE")
    if fixture:
        with open(fixture, encoding="utf-8") as f:
            return json.load(f)
    from . import integrations

    key = integrations.key_anywhere("nvd")  # a free NVD key raises the limit from 5 to 50 requests per 30 seconds, so calls can be closer together
    with _gap_lock:
        wait = (MIN_GAP_KEYED if key else MIN_GAP) - (time.time() - _last_call[0])
        if wait > 0:
            time.sleep(wait)
        _last_call[0] = time.time()
    req = urllib.request.Request(url, headers={"User-Agent": "Aegis-security-framework/1.0", **({"apiKey": key} if key else {})})
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=40) as r:
            data = json.loads(r.read())
    except Exception as exc:
        if key:
            integrations.note("nvd", False, int((time.time() - t0) * 1000), f"{type(exc).__name__}: {exc}")
        raise
    if key:
        integrations.note("nvd", True, int((time.time() - t0) * 1000), "scan")
    return data


def parse(payload: dict) -> list:
    out = []
    for item in payload.get("vulnerabilities", []):
        c = item["cve"]
        score, sev, vector = None, "UNKNOWN", ""
        for fam in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if fam in c.get("metrics", {}):
                m = c["metrics"][fam][0]
                score = m["cvssData"].get("baseScore")
                sev = (m["cvssData"].get("baseSeverity") or m.get("baseSeverity") or "UNKNOWN").upper()
                vector = m["cvssData"].get("vectorString", "")
                break
        desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
        cwes = sorted({w["description"][0]["value"] for w in c.get("weaknesses", []) if w.get("description")})
        out.append({"id": c["id"], "score": score, "severity": sev, "vector": vector, "published": c.get("published", "")[:10], "summary": desc[:400],
                    "cwe": cwes[:3], "refs": [r["url"] for r in c.get("references", [])[:3]]})
    out.sort(key=lambda x: -(x["score"] or 0))
    return out


def lookup(conn, vendor: str, product: str, version: str, force: bool = False) -> dict:
    """Returns {cves, total, cached, fetched_at, error}. Uses the cache when fresh; falls back to a stale cache if NVD is unreachable."""
    key = cpe(vendor, product, version)
    row = conn.execute("SELECT ts, payload FROM cve_cache WHERE key=?", (key,)).fetchone()
    if row and not force and time.time() - row["ts"] < CACHE_TTL:
        d = json.loads(row["payload"])
        return {**d, "cached": True, "fetched_at": row["ts"], "error": None}
    url = NVD + "?" + urllib.parse.urlencode({"virtualMatchString": key, "resultsPerPage": 100})
    try:
        payload = fetch_nvd(url)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        if row:
            d = json.loads(row["payload"])
            return {**d, "cached": True, "fetched_at": row["ts"], "error": f"NVD unreachable, showing cached results ({exc})"[:200]}
        return {"cves": [], "total": 0, "cached": False, "fetched_at": None, "error": f"NVD unreachable: {exc}"[:200]}
    data = {"cves": parse(payload), "total": payload.get("totalResults", 0)}
    now = time.time()
    conn.execute("INSERT OR REPLACE INTO cve_cache (key, ts, payload) VALUES (?,?,?)", (key, now, json.dumps(data)))
    conn.commit()
    return {**data, "cached": False, "fetched_at": now, "error": None}


def priority(cve_score, criticality: int) -> float:
    """CVSS weighted by how much the affected asset matters (1-5)."""
    return round((cve_score or 0) * (0.5 + criticality / 10), 1)
