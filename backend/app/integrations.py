"""Outside services Aegis can use with a free API key: what each one is for, where its key lives, how much of its allowance is spent,
whether it answers, and the lookups built on it.

- A key saved in Settings is stored sealed (AES-256-GCM, re-sealed on master-key rotation) and wins over one in the environment or
  api-keys.env, which is the fallback. No endpoint ever returns a key; an administrator sees only its last four characters.
- Every call goes to one fixed host per service over HTTPS; redirects are not followed, so a key cannot be sent anywhere else.
- Every call (lookup or test) is counted. Calls are refused before they are made once the service's allowance is spent, and a cached answer
  costs nothing.
"""
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from . import crypto, db

HASH = re.compile(r"^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$")
TTL_FOUND, TTL_MISSING, TTL_IP = 24 * 3600, 3600, 6 * 3600
WANNACRY = "24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c"  # a well-known sample, used to test lookups that need a hash


class LookupError_(Exception):
    def __init__(self, message: str, status: int = 502):
        super().__init__(message)
        self.status = status


# Limits are the free tier's published ones. per_minute is a safety margin under them; None means the service publishes no cap.
PROVIDERS: dict = {
    "virustotal": dict(
        name="VirusTotal", env="VIRUSTOTAL_API_KEY", host="www.virustotal.com", url="https://www.virustotal.com/gui/my-apikey", per_minute=4, per_day=500,
        pattern=r"[0-9a-fA-F]{64}", summary="Asks about 70 antivirus engines what they think of a file, using only its hash.",
        provides=["How many engines flag a sample, and the names they give it", "File type, size, first submission, threat label"],
        used_in=["Case page, Hash lookup tab"], limits="Free key: 4 lookups a minute, 500 a day."),
    "abusech": dict(
        name="abuse.ch (MalwareBazaar)", env="ABUSECH_AUTH_KEY", host="mb-api.abuse.ch", url="https://auth.abuse.ch/", per_minute=30, per_day=None,
        pattern=r"[A-Za-z0-9_-]{20,128}", summary="A community database of malware samples, a second opinion beside VirusTotal. One key also works for URLhaus and ThreatFox.",
        provides=["The family name researchers gave a sample", "File type, first seen, how it was delivered, tags"],
        used_in=["Case page, Hash lookup tab"], limits="Free, fair use. No published number; Aegis stays at 30 a minute."),
    "nvd": dict(
        name="NIST NVD", env="NVD_API_KEY", host="services.nvd.nist.gov", url="https://nvd.nist.gov/developers/request-an-api-key", per_minute=90, per_day=None,
        pattern=r"[0-9a-fA-F-]{36}", summary="The US government's list of known software vulnerabilities (CVEs).",
        provides=["The CVEs that match your software inventory, with scores", "A key raises the limit from 5 to 50 requests per 30 seconds"],
        used_in=["Vulnerabilities page, scans"], limits="Free key: 50 requests per 30 seconds (5 without a key)."),
    "abuseipdb": dict(
        name="AbuseIPDB", env="ABUSEIPDB_API_KEY", host="api.abuseipdb.com", url="https://www.abuseipdb.com/account/api", per_minute=30, per_day=1000,
        pattern=r"[0-9a-fA-F]{80}", summary="Community reports about IP addresses that scan, brute-force or attack.",
        provides=["An abuse confidence score from 0 to 100 and the number of reports", "Country, network owner and when it was last reported"],
        used_in=["SIEM: any event or alert with a public address, Check IP reputation"], limits="Free key: 1,000 checks a day."),
    "otx": dict(
        name="AlienVault OTX", env="OTX_API_KEY", host="otx.alienvault.com", url="https://otx.alienvault.com/settings", per_minute=30, per_day=None,
        pattern=r"[A-Za-z0-9_-]{20,128}", summary="A community threat-sharing network. People publish pulses, reports that list the indicators of one campaign.",
        provides=["How many community reports mention a sample", "The campaigns and tags they belong to"],
        used_in=["Case page, Hash lookup tab"], limits="Free. No published cap; Aegis stays at 30 a minute."),
}


def _spec(provider: str) -> dict:
    if provider not in PROVIDERS:
        raise LookupError_("Unknown service.", 404)
    return PROVIDERS[provider]


# ---------------------------------------------------------------- keys
def _skey(provider: str) -> str:
    return f"intel_{provider}"


def _stored(conn, provider: str) -> str:
    row = conn.execute("SELECT value FROM settings WHERE key=?", (_skey(provider),)).fetchone()
    return (json.loads(row["value"]) if row else {}).get("api_key", "")


def api_key(conn, provider: str) -> tuple[str, str]:
    """(key, where it came from): 'stored' (Settings) wins over 'environment' (the environment or api-keys.env); ('', '') if there is none."""
    sealed = _stored(conn, provider)
    if sealed:
        return crypto.unseal(sealed, b"intel").decode(), "stored"
    env = os.environ.get(_spec(provider)["env"], "").strip()
    return (env, "environment") if env else ("", "")


def key_anywhere(provider: str) -> str:
    """The key for code that has no connection to hand (the vulnerability scanner). Empty if none."""
    conn = db.connect()
    try:
        return api_key(conn, provider)[0]
    except Exception:
        return ""
    finally:
        conn.close()


def check_format(provider: str, key: str) -> None:
    if not re.fullmatch(_spec(provider)["pattern"], key):
        raise ValueError(f"That does not look like a {_spec(provider)['name']} key. Copy it again from {_spec(provider)['url']}.")


def set_key(conn, provider: str, key: str) -> None:
    key = key.strip()
    check_format(provider, key)
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?,?)", (_skey(provider), json.dumps({"api_key": crypto.seal(key.encode(), b"intel")})))
    conn.commit()


def remove_key(conn, provider: str) -> None:
    if not _stored(conn, provider):
        env = _spec(provider)["env"]
        raise ValueError("No key is saved in Settings." + (f" The one in use comes from the environment or api-keys.env ({env}); remove that line there and restart Aegis." if os.environ.get(env) else ""))
    conn.execute("DELETE FROM settings WHERE key=?", (_skey(provider),))
    conn.commit()


# ---------------------------------------------------------------- the call log: allowance, last result, health
def _limits(provider: str) -> tuple:
    s = _spec(provider)
    return s["per_minute"], s["per_day"]


def begin_call(conn, provider: str, kind: str) -> int:
    """Refuses (429) when the allowance is spent; otherwise counts the call before it is made, so a crash cannot make it free."""
    now = time.time()
    conn.execute("DELETE FROM integration_calls WHERE ts < ?", (now - 7 * 86400,))
    per_min, per_day = _limits(provider)
    m = db.one(conn, "SELECT COUNT(*) AS n, MIN(ts) AS first FROM integration_calls WHERE provider=? AND ts > ?", (provider, now - 60))
    if per_min and m["n"] >= per_min:
        raise LookupError_(f"Aegis has used its {per_min} {_spec(provider)['name']} calls for this minute. Try again in {int(60 - (now - m['first'])) + 1} seconds; an answer already looked up is served from the cache.", 429)
    if per_day:
        d = db.one(conn, "SELECT COUNT(*) AS n FROM integration_calls WHERE provider=? AND ts > ?", (provider, now - 86400))
        if d["n"] >= per_day:
            raise LookupError_(f"The day's {per_day} {_spec(provider)['name']} calls are used. Cached answers still work; new lookups can be made tomorrow.", 429)
    cur = conn.execute("INSERT INTO integration_calls (provider, ts, ok, ms, kind, detail) VALUES (?,?,NULL,0,?,'')", (provider, now, kind))
    conn.commit()
    return cur.lastrowid


def end_call(conn, call_id: int, ok: bool, ms: int, detail: str) -> None:
    conn.execute("UPDATE integration_calls SET ok=?, ms=?, detail=? WHERE id=?", (1 if ok else 0, ms, detail[:300], call_id))
    conn.commit()


def note(provider: str, ok: bool, ms: int, detail: str, kind: str = "lookup") -> None:
    """Record a call made by code without a connection (the NVD scanner)."""
    conn = db.connect()
    try:
        conn.execute("INSERT INTO integration_calls (provider, ts, ok, ms, kind, detail) VALUES (?,?,?,?,?,?)", (provider, time.time(), 1 if ok else 0, ms, kind, detail[:300]))
        conn.commit()
    finally:
        conn.close()


def _quota_key(provider: str) -> str:
    return f"intel_quota_{provider}"


def status(conn, admin: bool = False) -> list:
    now = time.time()
    out = []
    for pid, s in PROVIDERS.items():
        key, source = api_key(conn, pid)
        per_min, per_day = _limits(pid)
        used_min = db.one(conn, "SELECT COUNT(*) AS n FROM integration_calls WHERE provider=? AND ts > ?", (pid, now - 60))["n"]
        used_day = db.one(conn, "SELECT COUNT(*) AS n FROM integration_calls WHERE provider=? AND ts > ?", (pid, now - 86400))["n"]
        last = db.one(conn, "SELECT ts, ok, ms, kind, detail FROM integration_calls WHERE provider=? AND ok IS NOT NULL ORDER BY id DESC LIMIT 1", (pid,))
        tested = db.one(conn, "SELECT ts, ok, detail FROM integration_calls WHERE provider=? AND kind='test' AND ok IS NOT NULL ORDER BY id DESC LIMIT 1", (pid,))
        q = conn.execute("SELECT value FROM settings WHERE key=?", (_quota_key(pid),)).fetchone()
        qd = json.loads(q["value"]) if q else {}
        health = "not_set" if not key else "untested" if not last else "working" if last["ok"] else "failing"
        out.append({
            "id": pid, "name": s["name"], "summary": s["summary"], "provides": s["provides"], "used_in": s["used_in"], "limits": s["limits"], "get_key_url": s["url"], "env": s["env"],
            "configured": bool(key), "source": source or None, "also_in_environment": bool(source == "stored" and os.environ.get(s["env"])),
            "key_hint": ("..." + key[-4:]) if (admin and key) else None, "health": health,
            "usage": {"minute_used": used_min, "minute_limit": per_min, "day_used": used_day, "day_limit": per_day, "day_left": (per_day - used_day) if per_day else None},
            "provider_quota": qd.get("quota"), "facts": qd.get("facts") or [], "reported_at": qd.get("at"),
            "last": last, "last_test": tested,
        })
    return out


# ---------------------------------------------------------------- the network
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None  # never follow a redirect with a key attached


def _http(provider: str, method: str, path: str, headers: dict, data: bytes | None = None) -> tuple[int, dict, object]:
    """One call to the service's fixed host. Returns (status, response headers, parsed JSON or text). Replaced in tests."""
    url = f"https://{_spec(provider)['host']}{path}"
    req = urllib.request.Request(url, data=data, method=method, headers={"accept": "application/json", "User-Agent": "aegis/1.0", **headers})
    try:
        with urllib.request.build_opener(_NoRedirect).open(req, timeout=12) as r:
            code, hdrs, raw = r.status, dict(r.headers), r.read(2_000_000)
    except urllib.error.HTTPError as e:
        code, hdrs, raw = e.code, dict(e.headers or {}), e.read(100_000)
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise LookupError_(f"{_spec(provider)['name']} could not be reached from the server ({type(e).__name__}). Check its internet access.", 502) from e
    try:
        body: object = json.loads(raw or b"{}")
    except ValueError:
        body = raw.decode("utf-8", "replace")[:300]
    return code, {k.lower(): v for k, v in hdrs.items()}, body


def _call(conn, provider: str, kind: str, method: str, path: str, headers: dict, data: bytes | None = None):
    """Count it, make it, log how it went. Raises LookupError_ for a refusal; returns (code, headers, body) otherwise."""
    cid = begin_call(conn, provider, kind)
    t0 = time.time()
    try:
        code, hdrs, body = _http(provider, method, path, headers, data)
    except LookupError_ as e:
        end_call(conn, cid, False, int((time.time() - t0) * 1000), str(e))
        raise
    return cid, int((time.time() - t0) * 1000), code, hdrs, body


def _refuse(code: int, name: str) -> LookupError_ | None:
    if code in (401, 403):
        return LookupError_(f"{name} rejected the API key. Replace it in Settings, Integrations.", 502)
    if code == 429:
        return LookupError_(f"{name} says its own limit was reached. Try again in a minute.", 429)
    if code >= 400:
        return LookupError_(f"{name} answered with an error ({code}).", 502)
    return None


def _need_key(conn, provider: str) -> str:
    key, _ = api_key(conn, provider)
    if not key:
        raise LookupError_(f"No {_spec(provider)['name']} key is set. Add one in Settings, Integrations.", 409)
    return key


# ---------------------------------------------------------------- test (ping) for each service
def _save_quota(conn, provider: str, quota: dict | None, facts: list | None = None) -> None:
    """What the service itself told us last time: its own quota figure and any account details worth showing."""
    if quota or facts:
        conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?,?)", (_quota_key(provider), json.dumps({"quota": quota, "facts": facts or [], "at": time.time()})))
        conn.commit()


def test(conn, provider: str) -> dict:
    """Ask the service the cheapest question it can answer with this key. Returns {ok, detail, ms, quota}."""
    key = _need_key(conn, provider)
    s = _spec(provider)
    quota, facts = None, []
    if provider == "virustotal":
        cid, ms, code, hdrs, body = _call(conn, provider, "test", "GET", f"/api/v3/users/{urllib.parse.quote(key, safe='')}/overall_quotas", {"x-apikey": key})
        ok = code == 200 and isinstance(body, dict)
        d = ((body.get("data") or {}).get("api_requests_daily") or {}).get("user") if ok else None
        if d and "allowed" in d:
            quota = {"limit": d["allowed"], "used": d.get("used", 0), "left": d["allowed"] - d.get("used", 0), "period": "today", "from": "VirusTotal"}
        if ok:
            for label, k in (("This hour", "api_requests_hourly"), ("This month", "api_requests_monthly")):
                x = ((body.get("data") or {}).get(k) or {}).get("user")
                if x and "allowed" in x:
                    facts.append(f"{label}: {x.get('used', 0)} of {x['allowed']} lookups used")
        detail = ("The key works." + (f" VirusTotal reports {quota['used']} of {quota['limit']} daily lookups used." if quota else "")) if ok else ""
    elif provider == "abuseipdb":
        cid, ms, code, hdrs, body = _call(conn, provider, "test", "GET", "/api/v2/check?" + urllib.parse.urlencode({"ipAddress": "8.8.8.8", "maxAgeInDays": 30}), {"Key": key})
        ok = code == 200
        lim, rem = hdrs.get("x-ratelimit-limit"), hdrs.get("x-ratelimit-remaining")
        if lim and rem and lim.isdigit() and rem.isdigit():
            quota = {"limit": int(lim), "used": int(lim) - int(rem), "left": int(rem), "period": "today", "from": "AbuseIPDB"}
        detail = ("The key works." + (f" AbuseIPDB reports {quota['left']} of {quota['limit']} checks left today." if quota else "")) if ok else ""
    elif provider == "nvd":
        cid, ms, code, hdrs, body = _call(conn, provider, "test", "GET", "/rest/json/cves/2.0?" + urllib.parse.urlencode({"cveId": "CVE-2017-0144"}), {"apiKey": key})
        ok = code == 200 and isinstance(body, dict) and body.get("totalResults", 0) >= 1
        detail = "The key works: the EternalBlue CVE (CVE-2017-0144) came back." if ok else ""
    elif provider == "abusech":
        cid, ms, code, hdrs, body = _call(conn, provider, "test", "POST", "/api/v1/", {"Auth-Key": key, "content-type": "application/x-www-form-urlencoded"}, urllib.parse.urlencode({"query": "get_info", "hash": WANNACRY}).encode())
        qs = body.get("query_status") if isinstance(body, dict) else None
        ok = code == 200 and qs in ("ok", "hash_not_found")
        detail = "The key works." if ok else (f"abuse.ch answered {qs or code}." + (" It does not recognise this key. Aegis sent it exactly as abuse.ch documents. Check on auth.abuse.ch that the key has not been revoked or expired, and that it is the Auth-Key (not another credential); generating a new one fixes it." if qs == "unknown_auth_key" else ""))
    else:  # otx
        cid, ms, code, hdrs, body = _call(conn, provider, "test", "GET", "/api/v1/user/me", {"X-OTX-API-KEY": key})
        ok = code == 200 and isinstance(body, dict)
        if ok:
            facts = [f"Signed in as {body.get('username', 'an OTX user')}"] + [f"{lab}: {body[k]}" for lab, k in (("Member since", "member_since"), ("Pulses you published", "pulse_count"), ("Followers", "follower_count")) if body.get(k) not in (None, "", 0)]
        detail = f"The key works. Signed in as {body.get('username', 'an OTX user')}." if ok else ""
    if not ok and not detail:
        err = _refuse(code, s["name"])
        detail = str(err) if err else f"{s['name']} gave an answer Aegis did not expect ({code})."
    if ok:
        _save_quota(conn, provider, quota, facts)
    end_call(conn, cid, ok, ms, detail)
    return {"ok": ok, "detail": detail, "ms": ms, "quota": quota}


# ---------------------------------------------------------------- cache shared by the lookups
def _cache_get(conn, key: str, ttl_found: int, ttl_missing: int):
    row = db.one(conn, "SELECT ts, payload FROM hash_lookups WHERE hash=?", (key,))
    if not row:
        return None
    out = json.loads(row["payload"])
    return {**out, "cached": True, "fetched": row["ts"]} if time.time() - row["ts"] < (ttl_found if out.get("found") else ttl_missing) else None


def _cache_put(conn, key: str, out: dict) -> dict:
    now = time.time()
    conn.execute("INSERT OR REPLACE INTO hash_lookups (hash, ts, payload) VALUES (?,?,?)", (key, now, json.dumps(out)))
    conn.commit()
    return {**out, "cached": False, "fetched": now}


def valid_hash(h: str) -> str:
    h = (h or "").strip().lower()
    if not HASH.match(h):
        raise LookupError_("That is not a 32, 40 or 64 digit hex hash.", 422)
    return h


def _finish(conn, provider: str, cid: int, ms: int, code: int, ok: bool, detail: str):
    end_call(conn, cid, ok, ms, detail)
    err = _refuse(code, _spec(provider)["name"]) if not ok else None
    if err:
        raise err


# ---------------------------------------------------------------- lookups
def malwarebazaar(conn, h: str, refresh: bool = False) -> dict:
    h = valid_hash(h)
    if not refresh and (c := _cache_get(conn, f"abusech:{h}", TTL_FOUND, TTL_MISSING)):
        return c
    key = _need_key(conn, "abusech")
    cid, ms, code, _, body = _call(conn, "abusech", "lookup", "POST", "/api/v1/", {"Auth-Key": key, "content-type": "application/x-www-form-urlencoded"}, urllib.parse.urlencode({"query": "get_info", "hash": h}).encode())
    qs = body.get("query_status") if isinstance(body, dict) else None
    if code != 200 or qs not in ("ok", "hash_not_found"):
        _finish(conn, "abusech", cid, ms, code, False, f"abuse.ch answered {qs or code}")
        raise LookupError_(f"abuse.ch answered {qs or code}.", 502)
    end_call(conn, cid, True, ms, qs)
    if qs == "hash_not_found":
        return _cache_put(conn, f"abusech:{h}", {"found": False, "link": f"https://bazaar.abuse.ch/browse.php?search=sha256%3A{h}"})
    d = (body.get("data") or [{}])[0]
    intel = d.get("intelligence") or {}
    return _cache_put(conn, f"abusech:{h}", {
        "found": True, "signature": d.get("signature"), "file_type": d.get("file_type"), "file_name": d.get("file_name"), "first_seen": d.get("first_seen"),
        "delivery": d.get("delivery_method"), "tags": (d.get("tags") or [])[:10], "downloads": intel.get("downloads"), "link": f"https://bazaar.abuse.ch/sample/{d.get('sha256_hash', h)}/"})


def otx_hash(conn, h: str, refresh: bool = False) -> dict:
    h = valid_hash(h)
    if not refresh and (c := _cache_get(conn, f"otx:{h}", TTL_FOUND, TTL_MISSING)):
        return c
    key = _need_key(conn, "otx")
    cid, ms, code, _, body = _call(conn, "otx", "lookup", "GET", f"/api/v1/indicators/file/{h}/general", {"X-OTX-API-KEY": key})
    if code == 404:
        end_call(conn, cid, True, ms, "not found")
        return _cache_put(conn, f"otx:{h}", {"found": False, "link": f"https://otx.alienvault.com/indicator/file/{h}"})
    if code != 200 or not isinstance(body, dict):
        _finish(conn, "otx", cid, ms, code, False, f"OTX answered {code}")
        raise LookupError_(f"OTX answered {code}.", 502)
    end_call(conn, cid, True, ms, "ok")
    pi = body.get("pulse_info") or {}
    pulses = pi.get("pulses") or []
    tags = sorted({t for p in pulses for t in (p.get("tags") or [])})[:12]
    return _cache_put(conn, f"otx:{h}", {"found": (pi.get("count") or 0) > 0, "pulses": pi.get("count") or 0, "pulse_names": [p.get("name") for p in pulses[:5] if p.get("name")], "tags": tags,
                                         "link": f"https://otx.alienvault.com/indicator/file/{h}"})


def ip_reputation(conn, ip: str, refresh: bool = False) -> dict:
    import ipaddress

    try:
        a = ipaddress.ip_address(ip.strip())
    except ValueError:
        raise LookupError_("That is not an IP address.", 422)
    if not a.is_global:
        raise LookupError_("That address is private or reserved, so no outside service knows anything about it. Aegis does not send such addresses out.", 422)
    ip = str(a)
    if not refresh and (c := _cache_get(conn, f"ip:{ip}", TTL_IP, TTL_IP)):
        return c
    key = _need_key(conn, "abuseipdb")
    cid, ms, code, hdrs, body = _call(conn, "abuseipdb", "lookup", "GET", "/api/v2/check?" + urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90}), {"Key": key})
    if code != 200 or not isinstance(body, dict):
        _finish(conn, "abuseipdb", cid, ms, code, False, f"AbuseIPDB answered {code}")
        raise LookupError_(f"AbuseIPDB answered {code}.", 502)
    end_call(conn, cid, True, ms, "ok")
    d = body.get("data") or {}
    lim, rem = hdrs.get("x-ratelimit-limit"), hdrs.get("x-ratelimit-remaining")
    if lim and rem and lim.isdigit() and rem.isdigit():
        _save_quota(conn, "abuseipdb", {"limit": int(lim), "used": int(lim) - int(rem), "left": int(rem), "period": "today", "from": "AbuseIPDB"})
    return _cache_put(conn, f"ip:{ip}", {"found": True, "ip": ip, "score": d.get("abuseConfidenceScore"), "reports": d.get("totalReports"), "country": d.get("countryCode"), "isp": d.get("isp"),
                                         "usage": d.get("usageType"), "tor": d.get("isTor"), "last_reported": d.get("lastReportedAt"), "link": f"https://www.abuseipdb.com/check/{ip}"})


def cached_all(conn, h: str) -> dict:
    """What the server already holds for a hash from the other sources, never calling out (reports use this)."""
    out = {}
    for name, key in (("abusech", f"abusech:{h}"), ("otx", f"otx:{h}")):
        row = db.one(conn, "SELECT ts, payload FROM hash_lookups WHERE hash=?", (key,))
        if row:
            out[name] = {**json.loads(row["payload"]), "fetched": row["ts"]}
    return out
