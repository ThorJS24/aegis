"""External attack surface: find a domain's subdomains and exposed paths, and describe what answers.

This is the reconnaissance an attacker does first, turned round so the owner does it first. Two modes, with a hard line between them:

 - Passive. Uses only public records: the certificate-transparency logs (every public certificate ever issued names its hosts, so the logs list a domain's subdomains) and ordinary
   DNS. Nothing is sent to the target's web servers. Allowed for any domain, because it reads what is already public.
 - Full. Sends requests to the target: fetches pages, reads headers and the TLS certificate, and asks for common paths (.git, .env, backups, admin pages). That is an attack when it
   is not yours, so it runs only on a domain whose owner has proved control (a DNS record, a file in the web root, or a meta tag on the homepage: whichever access the owner
   actually has), or on a short list of sites their own operators have published for scanners to be tested against (DEMO_TARGETS).

Whatever the mode, every request is made to an address that was checked to be public, never to one the name merely resolves to later (no way to point a name at an internal
service and have Aegis fetch it), responses are capped in size, requests are slowed and counted, redirects are not followed, and the scan stops at a fixed budget.
"""
import concurrent.futures as cf
import hashlib
import http.client
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import threading
import time
import urllib.request

import dns.exception
import dns.resolver

from . import emailcheck

UA = "Aegis-ASM/1.0 (owner-verified scan)"
MAX_NAMES = 500          # subdomains resolved per scan
MAX_HOSTS = 12           # hosts probed over HTTP per scan
MAX_REQUESTS = 900       # HTTP requests in one scan, in total
BODY_CAP = 65536
CT_CAP = 8 * 1024 * 1024
ALLOW_PRIVATE = os.environ.get("SECUREAPP_RECON_ALLOW_PRIVATE") == "1"  # lab and tests only: aim the scanner at a machine on this computer

SEC_HEADERS = {
    "strict-transport-security": ("HSTS", "medium", "Without it a browser can be tricked into using plain HTTP. Send Strict-Transport-Security with a long max-age."),
    "content-security-policy": ("Content-Security-Policy", "medium", "It limits what a page may load or run, which blunts cross-site scripting."),
    "x-frame-options": ("X-Frame-Options", "low", "Stops other sites from showing this one inside a frame (clickjacking). frame-ancestors in a CSP does the same."),
    "x-content-type-options": ("X-Content-Type-Options", "low", "nosniff stops browsers from guessing a file's type and running it as a script."),
    "referrer-policy": ("Referrer-Policy", "low", "Controls how much of a page's address is sent to other sites."),
}
TECH = [("wordpress", "WordPress"), ("wp-content", "WordPress"), ("drupal", "Drupal"), ("joomla", "Joomla"), ("moodle", "Moodle"), ("django", "Django"), ("laravel", "Laravel"), ("next.js", "Next.js"),
        ("react", "React"), ("angular", "Angular"), ("jquery", "jQuery"), ("bootstrap", "Bootstrap"), ("asp.net", "ASP.NET"), ("php", "PHP"), ("tomcat", "Apache Tomcat"), ("nginx", "nginx"), ("apache", "Apache"), ("iis", "Microsoft IIS"),
        ("cloudflare", "Cloudflare"), ("cloudfront", "Amazon CloudFront"), ("akamai", "Akamai"), ("openresty", "OpenResty")]

# (path, what it would be, severity, how to tell it is real). A 200 on a catch-all site proves nothing, so sensitive paths are judged by what comes back, not by the status.
PATHS = [
    (".git/HEAD", "Git repository exposed", "critical", "git"), (".git/config", "Git configuration exposed", "critical", "gitcfg"), (".env", "Environment file exposed (often holds passwords and keys)", "critical", "env"),
    (".svn/entries", "Subversion data exposed", "high", "any"), ("backup.zip", "Backup archive downloadable", "high", "binary"), ("backup.sql", "Database dump downloadable", "critical", "binary"),
    ("db.sql", "Database dump downloadable", "critical", "binary"), ("dump.sql", "Database dump downloadable", "critical", "binary"), ("site.zip", "Site archive downloadable", "high", "binary"), ("www.zip", "Site archive downloadable", "high", "binary"),
    ("config.php.bak", "Configuration backup downloadable", "high", "any"), ("wp-config.php.bak", "WordPress configuration backup", "critical", "any"), ("phpinfo.php", "phpinfo() page exposed", "high", "phpinfo"),
    ("server-status", "Apache status page exposed", "medium", "any"), ("server-info", "Apache server info exposed", "medium", "any"), ("actuator/env", "Spring Boot environment endpoint exposed", "high", "any"),
    ("actuator/health", "Spring Boot health endpoint reachable", "low", "any"), ("actuator", "Spring Boot actuator reachable", "medium", "any"), ("debug", "Debug page reachable", "medium", "any"),
    ("admin", "Administration page reachable", "medium", "page"), ("administrator", "Administration page reachable", "medium", "page"), ("login", "Sign-in page", "info", "page"), ("wp-login.php", "WordPress sign-in page", "info", "page"),
    ("wp-admin/", "WordPress administration", "info", "page"), ("xmlrpc.php", "WordPress XML-RPC enabled (used for password guessing)", "medium", "any"), ("phpmyadmin/", "phpMyAdmin reachable", "high", "page"),
    ("pma/", "phpMyAdmin reachable", "high", "page"), ("manager/html", "Tomcat manager reachable", "high", "page"), ("console", "Management console reachable", "medium", "page"), ("jenkins/", "Jenkins reachable", "medium", "page"),
    ("api", "API root reachable", "info", "page"), ("api/v1", "API root reachable", "info", "page"), ("swagger", "API documentation reachable", "low", "page"), ("swagger-ui.html", "API documentation reachable", "low", "page"),
    ("openapi.json", "API description downloadable", "low", "json"), ("swagger.json", "API description downloadable", "low", "json"), ("graphql", "GraphQL endpoint reachable", "low", "any"),
    ("robots.txt", "robots.txt", "info", "text"), ("sitemap.xml", "sitemap.xml", "info", "xml"), (".well-known/security.txt", "security.txt (where to report a flaw)", "info", "text"), ("security.txt", "security.txt (where to report a flaw)", "info", "text"),
    (".DS_Store", "macOS folder listing file exposed", "medium", "binary"), ("crossdomain.xml", "Flash cross-domain policy", "low", "xml"), ("test", "Test page reachable", "low", "page"), ("tmp/", "Temporary directory reachable", "medium", "page"),
    ("uploads/", "Uploads directory reachable", "low", "listing"), ("files/", "Files directory reachable", "low", "listing"), ("old/", "Old copy of the site reachable", "medium", "page"), ("dev/", "Development copy reachable", "medium", "page"),
    ("staging/", "Staging copy reachable", "medium", "page"), ("cgi-bin/", "CGI directory reachable", "low", "page"), ("health", "Health endpoint reachable", "info", "any"), ("status", "Status page reachable", "info", "any"),
]
SEV = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


class Refused(ValueError):
    pass


# ------------------------------------------------------------------ the network, in one place so tests can replace it
class Net:
    """Everything that touches the outside world. Replaced in tests."""

    def __init__(self):
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = 3
        self.resolver.lifetime = 4

    def ct(self, domain: str) -> list[dict]:
        fx = os.environ.get("SECUREAPP_RECON_FIXTURE")
        if fx:
            return json.loads(open(fx, encoding="utf-8").read()).get(domain, [])
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read(CT_CAP + 1)
        if len(raw) > CT_CAP:
            raise Refused("The certificate log answer was too large to read safely. Try a narrower domain.")
        return json.loads(raw or b"[]")

    def txt(self, name: str) -> list[str]:
        try:
            return ["".join(p.decode("utf-8", "replace") for p in r.strings) for r in self.resolver.resolve(name, "TXT")]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
            return []

    def lookup(self, name: str) -> dict:
        out = {"a": [], "aaaa": [], "cname": [], "dangling": False}
        for rt, key in (("A", "a"), ("AAAA", "aaaa"), ("CNAME", "cname")):
            try:
                out[key] = sorted({str(r).rstrip(".") for r in self.resolver.resolve(name, rt)})
            except (dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
                pass
            except dns.resolver.NXDOMAIN:
                break
        if out["cname"] and not out["a"] and not out["aaaa"]:
            try:
                self.resolver.resolve(out["cname"][0], "A")
            except dns.resolver.NXDOMAIN:
                out["dangling"] = True  # points at a name that no longer exists: whoever registers it can serve content on yours
            except (dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
                pass
        return out

    def get(self, host: str, path: str, scheme: str, ip: str, port: int | None = None) -> dict:
        """One GET to a checked address. No redirects, a capped body, short timeouts."""
        port = port or (443 if scheme == "https" else 80)
        tls = None
        try:
            if scheme == "https":
                ctx = ssl.create_default_context()

                class _Conn(http.client.HTTPSConnection):
                    def connect(self):  # connect to the address we checked, but name the host for SNI and certificate checks
                        sock = socket.create_connection((ip, port), self.timeout)
                        self.sock = self._context.wrap_socket(sock, server_hostname=host)

                conn = _Conn(host, port, timeout=6, context=ctx)
            else:
                conn = http.client.HTTPConnection(ip, port, timeout=6)
            conn.request("GET", "/" + path.lstrip("/"), headers={"Host": host, "User-Agent": UA, "Accept": "*/*", "Connection": "close"})
            resp = conn.getresponse()
            body = resp.read(BODY_CAP)
            if scheme == "https" and getattr(conn, "sock", None):
                c = conn.sock.getpeercert() or {}
                if c:
                    subj = dict(x[0] for x in c.get("subject", ()))
                    iss = dict(x[0] for x in c.get("issuer", ()))
                    na = ssl.cert_time_to_seconds(c["notAfter"]) if c.get("notAfter") else None
                    tls = {"subject": subj.get("commonName", ""), "issuer": iss.get("organizationName") or iss.get("commonName", ""), "expires": na,
                           "days_left": int((na - time.time()) // 86400) if na else None}
            conn.close()
            return {"status": resp.status, "headers": {k.lower(): v for k, v in resp.getheaders()}, "body": body, "tls": tls, "error": ""}
        except ssl.SSLCertVerificationError as e:
            return {"status": 0, "headers": {}, "body": b"", "tls": None, "error": f"certificate not valid: {e.verify_message}"}
        except (OSError, http.client.HTTPException) as e:
            return {"status": 0, "headers": {}, "body": b"", "tls": None, "error": type(e).__name__}


NET = Net()


# ------------------------------------------------------------------ guards
def public_ips(host: str) -> list[str]:
    """The addresses a name resolves to, refusing the whole name if any is internal: a name that can point inside is not one Aegis will send requests to."""
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise Refused("That name does not resolve.")
    ips = sorted({i[4][0] for i in infos})
    if not ips:
        raise Refused("That name does not resolve.")
    if not ALLOW_PRIVATE:
        for ip in ips:
            a = ipaddress.ip_address(ip)
            if a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_multicast or a.is_unspecified:
                raise Refused("That name resolves to a private or internal address, which this scanner will not contact.")
    return ips


def valid(domain: str) -> str:
    d = (domain or "").strip().lower().rstrip(".")
    if not emailcheck.valid(d):
        raise Refused("Enter a registered domain name such as example.edu.")
    return d


def token_for(domain: str, secret: bytes) -> str:
    """The same domain always gets the same token, so the record can be published once and checked any time."""
    return "aegis-verify=" + hashlib.sha256(secret + domain.encode()).hexdigest()[:32]


# Three ways to show you control a domain, so there is always one you can actually do. Each needs a different kind of access,
# which is the point: only someone who can edit DNS, or upload a file to the web root, or edit the homepage, can satisfy one.
FILE_PATH = ".well-known/aegis-verify.txt"
META_NAME = "aegis-site-verification"


def verify_dns(domain: str, secret: bytes) -> bool:
    return token_for(domain, secret) in NET.txt(f"_aegis-verify.{domain}")


def _fetch_root(domain: str, path: str = "") -> bytes | None:
    try:
        ip = public_ips(domain)[0]
    except Refused:
        return None
    for scheme in ("https", "http"):
        r = NET.get(domain, path, scheme, ip)
        if r["status"] == 200:
            return r["body"]
    return None


def verify_file(domain: str, secret: bytes) -> bool:
    body = _fetch_root(domain, FILE_PATH)
    return bool(body) and token_for(domain, secret) in body.decode("utf-8", "replace")


def verify_meta(domain: str, secret: bytes) -> bool:
    body = _fetch_root(domain)
    if not body:
        return False
    text = body[:30000].decode("utf-8", "replace")
    m = re.search(rf'<meta[^>]+name=["\']{re.escape(META_NAME)}["\'][^>]+content=["\']([^"\']+)', text, re.I)
    return bool(m) and m.group(1).strip() == token_for(domain, secret)


def verify(domain: str, secret: bytes) -> str | None:
    """Which method proved control, checked in the order that costs least to check. None if none of them do."""
    if verify_dns(domain, secret):
        return "dns"
    if verify_file(domain, secret):
        return "file"
    if verify_meta(domain, secret):
        return "meta"
    return None


# Sites explicitly offered by their operators for testing a scanner against, so a demo does not need your own domain.
# These are not Aegis's and not yours: scans against them are allowed because the operator says so, nothing more.
DEMO_TARGETS = {
    "testphp.vulnweb.com": "An intentionally vulnerable site published by Acunetix (a web-scanner vendor) specifically for testing scanners like this one against. Not owned by you or by Aegis.",
}


# ------------------------------------------------------------------ passive discovery
def passive(domain: str) -> dict:
    """Names from the certificate logs, each resolved, with what is odd about it."""
    rows = NET.ct(domain)
    names: dict[str, dict] = {}
    wild: set[str] = set()
    for r in rows:
        for raw in str(r.get("name_value", "")).split(chr(10)):
            n = raw.strip().lower().rstrip(".")
            if n.startswith("*."):  # a wildcard names no host in particular: note it, but do not invent the host it sits on
                base = n[2:]
                if base == domain or base.endswith("." + domain):
                    wild.add(base)
                continue
            if n and (n == domain or n.endswith("." + domain)) and re.fullmatch(r"[a-z0-9._-]+", n):
                e = names.setdefault(n, {"name": n, "first_seen": r.get("not_before", ""), "issuers": set(), "certs": 0})
                e["certs"] += 1
                e["issuers"].add(str(r.get("issuer_name", "")).split("O=")[-1].split(",")[0].strip() or "unknown")
                if r.get("not_before") and (not e["first_seen"] or str(r["not_before"]) < str(e["first_seen"])):
                    e["first_seen"] = r["not_before"]
    ordered = sorted(names.values(), key=lambda e: (e["name"] != domain, e["name"]))
    truncated = len(ordered) > MAX_NAMES
    ordered = ordered[:MAX_NAMES]

    def one(e):
        res = NET.lookup(e["name"])
        ips = res["a"] + res["aaaa"]
        flags = []
        if not ips and not res["cname"]:
            flags.append("does not resolve")
        if res["dangling"]:
            flags.append("dangling CNAME")
        if any(ipaddress.ip_address(i).is_private for i in ips):
            flags.append("internal address in public DNS")
        return {**e, "issuers": sorted(e["issuers"]), **res, "flags": flags, "live": bool(ips)}

    with cf.ThreadPoolExecutor(max_workers=16) as pool:
        subs = list(pool.map(one, ordered))
    return {"subdomains": subs, "certificates": len(rows), "truncated": truncated, "wildcards": sorted(wild)}


# ------------------------------------------------------------------ one host over HTTP
def _title(body: bytes) -> str:
    m = re.search(rb"<title[^>]*>(.*?)</title>", body[:20000], re.I | re.S)
    return re.sub(r"\s+", " ", m.group(1).decode("utf-8", "replace")).strip()[:140] if m else ""


def _tech(headers: dict, body: bytes) -> list[str]:
    hay = (" ".join(f"{k}: {v}" for k, v in headers.items() if k in ("server", "x-powered-by", "x-generator", "via", "x-aspnet-version", "set-cookie")) + " "
           + body[:30000].decode("utf-8", "replace")[:30000]).lower()
    gen = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', body[:30000].decode("utf-8", "replace"), re.I)
    found = []
    for needle, name in TECH:
        if needle in hay and name not in found:
            found.append(name)
    if gen and gen.group(1)[:60] not in found:
        found.append(gen.group(1)[:60])
    return found


class Budget:
    def __init__(self, n):
        self.left = n
        self.lock = threading.Lock()

    def take(self) -> bool:
        with self.lock:
            if self.left <= 0:
                return False
            self.left -= 1
            return True


def probe_host(host: str, budget: Budget) -> dict:
    """The front page of one host: how it answers, what it is built with, which protections it sends, and its certificate."""
    out = {"host": host, "reachable": False, "scheme": "", "status": 0, "title": "", "server": "", "tech": [], "headers_present": [], "headers_missing": [], "tls": None, "tls_error": "", "redirect": "",
           "forms": 0, "login_form": False, "links": 0, "findings": [], "powered_by": ""}
    try:
        ip = public_ips(host)[0]
    except Refused as e:
        out["error"] = str(e)
        return out
    for scheme in ("https", "http"):
        if not budget.take():
            break
        r = NET.get(host, "", scheme, ip)
        if r["error"].startswith("certificate not valid"):
            out["tls_error"] = r["error"]
        if r["status"]:
            body = r["body"]
            h = r["headers"]
            out.update(reachable=True, scheme=scheme, status=r["status"], title=_title(body), server=h.get("server", ""), powered_by=h.get("x-powered-by", ""), tech=_tech(h, body), tls=r["tls"], redirect=h.get("location", ""),
                       forms=len(re.findall(rb"<form\b", body, re.I)), login_form=bool(re.search(rb"type=[\"']?password", body, re.I)), links=len(re.findall(rb"<a\s[^>]*href=", body, re.I)))
            out["headers_present"] = [v[0] for k, v in SEC_HEADERS.items() if k in h]
            out["headers_missing"] = [v[0] for k, v in SEC_HEADERS.items() if k not in h and not (k == "x-frame-options" and "frame-ancestors" in h.get("content-security-policy", ""))]
            if scheme == "http" and not out["tls"] and not out["tls_error"]:
                out["findings"].append(("high", host, "is served over plain HTTP only", "Everything sent to and from it, including passwords, can be read or changed on the way. Serve it over HTTPS and redirect HTTP to it."))
            break
    if not out["reachable"]:
        return out
    if out["tls_error"]:
        out["findings"].append(("high", host, "has an HTTPS certificate that is not valid", out["tls_error"] + ". Browsers will warn visitors, and some clients will refuse to connect."))
    t = out["tls"]
    if t and t["days_left"] is not None and t["days_left"] < 30:
        dl = t["days_left"]
        out["findings"].append(("high" if dl < 7 else "medium", host, f"has a certificate that {'has expired' if dl < 0 else f'expires in {dl} days'}", "Renew it, and automate renewal so it cannot lapse unnoticed."))
    if out["scheme"] == "https":
        for k, (label, sev, why) in SEC_HEADERS.items():
            if label in out["headers_missing"]:
                out["findings"].append((sev, host, f"sends no {label} header", why))
    announced = out["server"] if re.search(r"\d+\.\d+", out["server"]) else out["powered_by"]
    if announced:
        out["findings"].append(("low", host, f"announces its software ({announced})", "A version number tells an attacker exactly which known flaws to try. Hide it in the server configuration."))
    if out["login_form"] and out["scheme"] == "http":
        out["findings"].append(("high", host, "has a password form on a page served over HTTP", "The password travels in the clear."))
    return out


def discover_paths(host: str, scheme: str, budget: Budget, cancel) -> dict:
    """Ask a host for the paths attackers ask for first, and judge each answer by what it contains, because a site that answers 200 to everything proves nothing."""
    try:
        ip = public_ips(host)[0]
    except Refused as e:
        return {"host": host, "found": [], "error": str(e)}
    if not budget.take():
        return {"host": host, "found": [], "error": "request budget used up"}
    probe = NET.get(host, "aegis-" + secrets.token_hex(6), scheme, ip)  # a path that cannot exist: how does this site say "not found"?
    soft = probe["status"] == 200
    soft_len = len(probe["body"]) if soft else -1
    found = []

    def one(item):
        path, label, sev, kind = item
        if cancel() or not budget.take():
            return None
        time.sleep(0.12)
        r = NET.get(host, path, scheme, ip)
        st, body, h = r["status"], r["body"], r["headers"]
        if st == 0 or st == 404 or st >= 500:
            return None
        if soft and st == 200 and abs(len(body) - soft_len) < 40:
            return None  # the catch-all page, not this path
        ct = h.get("content-type", "").lower()
        text = body[:4000].decode("utf-8", "replace")
        real = None
        if kind == "git":
            real = text.startswith("ref:")
        elif kind == "gitcfg":
            real = "[core]" in text
        elif kind == "env":
            real = bool(re.search(r"^[A-Z][A-Z0-9_]{2,}=", text, re.M))
        elif kind == "phpinfo":
            real = "phpinfo()" in text or "PHP Version" in text
        elif kind == "binary":
            real = st == 200 and "text/html" not in ct
        elif kind == "json":
            real = st == 200 and ("json" in ct or text.lstrip().startswith("{")) and ("swagger" in text or "openapi" in text)
        elif kind in ("text", "xml"):
            real = st == 200 and "text/html" not in ct
        elif kind == "listing":
            real = st == 200 and "Index of" in text
        elif kind in ("page", "any"):
            real = st in (200, 401, 403) or (st in (301, 302) and kind == "page")
        if not real:
            return None
        s = sev
        if st in (401, 403):
            s = "info" if sev in ("medium", "low") else sev  # it is there but guarded
        return {"path": "/" + path, "status": st, "what": label, "severity": s, "length": len(body), "type": ct.split(";")[0], "redirect": h.get("location", "")}

    with cf.ThreadPoolExecutor(max_workers=4) as pool:
        for r in pool.map(one, PATHS):
            if r:
                found.append(r)
    found.sort(key=lambda f: (SEV[f["severity"]], f["path"]))
    return {"host": host, "found": found, "catch_all": soft, "error": ""}


def gather(host: str, scheme: str, found: list[dict]) -> dict:
    """What robots.txt, the sitemap and security.txt say, when they exist."""
    out = {"disallowed": [], "sitemaps": [], "security_contact": "", "security_expires": ""}
    try:
        ip = public_ips(host)[0]
    except Refused:
        return out
    for path, key in (("robots.txt", "robots"), (".well-known/security.txt", "sec")):
        if not any(f["path"] == "/" + path for f in found):
            continue
        r = NET.get(host, path, scheme, ip)
        text = r["body"][:BODY_CAP].decode("utf-8", "replace")
        if key == "robots":
            for ln in text.splitlines():
                m = re.match(r"\s*disallow:\s*(\S+)", ln, re.I)
                if m and len(out["disallowed"]) < 40:
                    out["disallowed"].append(m.group(1)[:120])
                m = re.match(r"\s*sitemap:\s*(\S+)", ln, re.I)
                if m and len(out["sitemaps"]) < 5:
                    out["sitemaps"].append(m.group(1)[:200])
        else:
            for ln in text.splitlines():
                m = re.match(r"\s*(contact|expires):\s*(.+)", ln, re.I)
                if m:
                    out["security_contact" if m.group(1).lower() == "contact" else "security_expires"] = m.group(2).strip()[:200]
    return out


# ------------------------------------------------------------------ a whole scan
SCANS: dict[str, dict] = {}


def start(domain: str, full: bool, paths: bool, owner_ok: bool, who: str = "", hosts: list[str] | None = None, on_done=None) -> str:
    """Begin a scan in the background. A full scan of a domain that is not verified is refused here, not just in the page."""
    domain = valid(domain)
    if full and not owner_ok and domain not in DEMO_TARGETS:
        raise Refused("Full scans send requests to the target, so they run only on a domain you have proved you control (or a listed public demo target). Verify it first.")
    if sum(1 for s in SCANS.values() if s["state"] == "running") >= 3:
        raise Refused("Three scans are already running. Wait for one to finish.")
    if any(s["state"] == "running" and s["domain"] == domain for s in SCANS.values()):
        raise Refused("A scan of that domain is already running.")
    sid = secrets.token_hex(5)
    st = {"id": sid, "domain": domain, "mode": "full" if full else "passive", "paths": bool(paths and full), "state": "running", "stage": "Reading the certificate logs", "progress": 0, "started": time.time(), "finished": None,
          "by": who, "result": None, "error": ""}
    SCANS[sid] = st
    for old in sorted(SCANS, key=lambda k: SCANS[k]["started"])[:-30]:
        SCANS.pop(old, None)
    threading.Thread(target=_run, args=(st, hosts, on_done), daemon=True, name=f"scn-recon-{sid}").start()
    return sid


def _run(st: dict, wanted: list[str] | None, on_done=None):
    domain, cancelled = st["domain"], lambda: st.get("cancel", False)
    try:
        p = passive(domain)
        st.update(stage="Resolving names", progress=30)
        res = {"domain": domain, "mode": st["mode"], "subdomains": p["subdomains"], "certificates": p["certificates"], "truncated": p["truncated"], "wildcards": p["wildcards"], "web": [], "paths": [], "gathered": {}, "findings": []}
        for s in p["subdomains"]:
            for fl in s["flags"]:
                if fl == "dangling CNAME":
                    res["findings"].append(("high", f"{s['name']} is a dangling CNAME", f"It points at {s['cname'][0] if s['cname'] else 'a name'} which no longer exists. Anyone who registers that name can serve their own content under yours (subdomain takeover). Delete the record or restore the target."))
                elif fl == "internal address in public DNS":
                    res["findings"].append(("medium", f"{s['name']} publishes an internal address", "A private address in public DNS tells outsiders how your internal network is laid out. Move it to an internal DNS zone."))
        for w in p["wildcards"]:
            res["findings"].append(("low", f"A wildcard certificate covers *.{w}", "One key then proves identity for every subdomain, so if it leaks, an attacker can impersonate any of them. Prefer separate certificates for sensitive hosts."))
        live = [s["name"] for s in p["subdomains"] if s["live"]]
        web_findings: list[tuple] = []
        if st["mode"] == "full":
            hosts = [h for h in (wanted or live) if h in live][:MAX_HOSTS] or live[:MAX_HOSTS]
            budget = Budget(MAX_REQUESTS)
            for i, h in enumerate(hosts):
                if cancelled():
                    break
                st.update(stage=f"Looking at {h}", progress=30 + int(40 * i / max(1, len(hosts))))
                w = probe_host(h, budget)
                res["web"].append(w)
                web_findings += w["findings"]
            if st["paths"]:
                for i, w in enumerate([x for x in res["web"] if x["reachable"]][:6]):
                    if cancelled():
                        break
                    st.update(stage=f"Asking {w['host']} for common paths", progress=70 + int(25 * i / 6))
                    d = discover_paths(w["host"], w["scheme"], budget, cancelled)
                    res["paths"].append(d)
                    res["gathered"][w["host"]] = gather(w["host"], w["scheme"], d["found"])
                    for f in d["found"]:
                        if SEV[f["severity"]] <= 3:
                            res["findings"].append((f["severity"], f"{w['host']}{f['path']}: {f['what']}", f"Answered {f['status']} with {f['length']} bytes. Remove it from the web root or block it, and treat anything it exposed as compromised."))
                    if not res["gathered"][w["host"]]["security_contact"] and not any(f["path"].endswith("security.txt") for f in d["found"]):
                        res["findings"].append(("low", f"{w['host']} has no security.txt", "A security.txt file tells researchers who to contact about a flaw, so a report reaches you instead of public disclosure."))
        res["findings"] = [{"severity": s, "title": t, "fix": why, "hosts": []} for s, t, why in sorted(res["findings"], key=lambda f: (SEV[f[0]], f[1]))] + _grouped(web_findings)
        res["findings"].sort(key=lambda f: (SEV[f["severity"]], f["title"]))
        res["summary"] = _summary(res)
        st.update(result=res, state="cancelled" if cancelled() else "finished", stage="Done", progress=100, finished=time.time())
    except Refused as e:
        st.update(state="failed", error=str(e), finished=time.time())
    except Exception as e:  # a scan must never take the server down
        st.update(state="failed", error=f"{type(e).__name__}: the scan stopped. Try again, or check that this server can reach the internet.", finished=time.time())
    if on_done:
        try:
            on_done(st)
        except Exception:
            pass  # keeping the history is a convenience; the scan result is still in memory


def _grouped(items: list[tuple]) -> list[dict]:
    """The same problem on several hosts is one finding that names them, not one finding per host: twenty copies of 'no HSTS' bury the two things that matter."""
    groups: dict[tuple, list[str]] = {}
    for sev, host, what, why in items:
        groups.setdefault((sev, what, why), []).append(host)
    out = []
    for (sev, what, why), hosts in groups.items():
        title = f"{hosts[0]} {what}" if len(hosts) == 1 else f"{len(hosts)} hosts {what}"
        out.append({"severity": sev, "title": title, "fix": why, "hosts": hosts})
    return out


def _summary(res: dict) -> dict:
    subs = res["subdomains"]
    tech: dict[str, int] = {}
    for w in res["web"]:
        for t in w["tech"]:
            tech[t] = tech.get(t, 0) + 1
    issuers: dict[str, int] = {}
    for s in subs:
        for i in s["issuers"]:
            issuers[i] = issuers.get(i, 0) + 1
    sev = {k: sum(1 for f in res["findings"] if f["severity"] == k) for k in SEV}
    return {"subdomains": len(subs), "live": sum(1 for s in subs if s["live"]), "web_hosts": sum(1 for w in res["web"] if w["reachable"]), "paths_found": sum(len(p["found"]) for p in res["paths"]),
            "technologies": sorted(tech.items(), key=lambda x: -x[1]), "issuers": sorted(issuers.items(), key=lambda x: -x[1]), "severity": sev,
            "addresses": sorted({a for s in subs for a in s["a"]})[:60]}
