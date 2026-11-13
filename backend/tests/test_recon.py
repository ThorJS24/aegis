"""Attack surface: passive discovery for anyone, full scans only for verified owners, no requests to internal addresses, and findings judged by content."""
import socket
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_api import Base  # noqa: E402  (also sets up the temp data directory)

from app import crypto, recon  # noqa: E402

CT = [
    {"name_value": "example.edu\nwww.example.edu", "not_before": "2024-01-01", "issuer_name": "C=US, O=Let's Encrypt, CN=R3"},
    {"name_value": "*.example.edu", "not_before": "2023-05-05", "issuer_name": "C=US, O=DigiCert Inc, CN=DigiCert"},
    {"name_value": "lms.example.edu\nold-portal.example.edu", "not_before": "2022-02-02", "issuer_name": "C=US, O=Let's Encrypt, CN=R3"},
    {"name_value": "intranet.example.edu", "not_before": "2021-01-01", "issuer_name": "C=US, O=Let's Encrypt, CN=R3"},
    {"name_value": "evil.com\nnotexample.edu\nbad name.example.edu", "not_before": "2020-01-01", "issuer_name": "x"},
]
DNS = {
    "example.edu": {"a": ["93.184.216.34"], "aaaa": [], "cname": [], "dangling": False},
    "www.example.edu": {"a": ["93.184.216.34"], "aaaa": [], "cname": [], "dangling": False},
    "lms.example.edu": {"a": ["93.184.216.40"], "aaaa": [], "cname": [], "dangling": False},
    "old-portal.example.edu": {"a": [], "aaaa": [], "cname": ["gone.herokuapp.example"], "dangling": True},
    "intranet.example.edu": {"a": ["10.1.2.3"], "aaaa": [], "cname": [], "dangling": False},
}
HTML = b"<html><head><title>Example University</title><meta name=generator content='WordPress 6.0'></head><body><a href=/a>a</a><a href=/b>b</a><form><input type=password></form></body></html>"


class FakeNet:
    def __init__(self, web):
        self.web, self.calls, self.txts = web, [], {}

    def ct(self, d):
        return CT

    def txt(self, name):
        return self.txts.get(name, [])

    def lookup(self, name):
        return DNS.get(name, {"a": [], "aaaa": [], "cname": [], "dangling": False})

    def get(self, host, path, scheme, ip):
        self.calls.append((host, path, scheme))
        return self.web(host, path, scheme)


def resp(status=200, body=b"", headers=None, tls=None, error=""):
    return {"status": status, "headers": {k.lower(): v for k, v in (headers or {}).items()}, "body": body, "tls": tls, "error": error}


def site(host, path, scheme):
    """A small site with a leaked Git repository and environment file, and a proper 404 for everything else."""
    if path == "":
        return resp(200, HTML, {"Server": "nginx/1.14.0", "X-Powered-By": "PHP/7.2"}, tls={"subject": host, "issuer": "Let's Encrypt", "expires": 0, "days_left": 12})
    if path == ".git/HEAD":
        return resp(200, b"ref: refs/heads/main\n", {"Content-Type": "text/plain"})
    if path == ".env":
        return resp(200, b"APP_KEY=base64:abc\nDB_PASSWORD=hunter2\n", {"Content-Type": "text/plain"})
    if path == "robots.txt":
        return resp(200, b"User-agent: *\nDisallow: /secret-admin/\nSitemap: https://example.edu/sitemap.xml\n", {"Content-Type": "text/plain"})
    if path == "admin":
        return resp(403, b"forbidden")
    return resp(404, b"not found")


def catch_all(host, path, scheme):
    """A site that answers 200 with the same page to anything, which must not produce a single finding."""
    return resp(200, b"<html>" + b"x" * 500 + b"</html>", {"Content-Type": "text/html"}, tls={"subject": host, "issuer": "x", "expires": 0, "days_left": 200})


class Recon(Base):
    def setUp(self):
        self.enrol_mfa()
        self._net, self._pub = recon.NET, recon.public_ips
        recon.NET = FakeNet(site)
        recon.public_ips = lambda host: ["93.184.216.34"]
        recon.SCANS.clear()

    def tearDown(self):
        recon.NET, recon.public_ips = self._net, self._pub

    def add_and_verify(self, d="example.edu", via="dns"):
        r = self.client.post("/api/recon/domains", headers=self.h, json={"domain": d})
        self.assertEqual(r.status_code, 200, r.text)
        rec = r.json()["methods"]["dns"]
        self.assertEqual(rec["name"], f"_aegis-verify.{d}")
        if via == "dns":
            recon.NET.txts[rec["name"]] = [rec["value"]]
        v = self.client.post(f"/api/recon/domains/{d}/verify", headers=self.h)
        self.assertEqual(v.status_code, 200, v.text)
        return v.json()

    def scan(self, **body):
        r = self.client.post("/api/recon/scan", headers=self.h, json=body)
        if r.status_code != 200:
            return r
        self.settle_scenarios()
        return self.client.get(f"/api/recon/scans/{r.json()['id']}")

    # -------------------------------------------------------------- passive
    def test_passive_finds_names_in_the_certificate_logs_and_flags_what_is_odd(self):
        r = self.scan(domain="example.edu", mode="passive")
        self.assertEqual(r.status_code, 200, r.text)
        res = r.json()["result"]
        names = {s["name"] for s in res["subdomains"]}
        self.assertEqual(names, {"example.edu", "www.example.edu", "lms.example.edu", "old-portal.example.edu", "intranet.example.edu"}, "other domains and invalid names are dropped, wildcards are stripped")
        by = {s["name"]: s for s in res["subdomains"]}
        self.assertIn("dangling CNAME", by["old-portal.example.edu"]["flags"])
        self.assertIn("internal address in public DNS", by["intranet.example.edu"]["flags"])
        titles = {f["title"] for f in res["findings"]}
        self.assertTrue(any("dangling" in t for t in titles))
        self.assertTrue(any("internal address" in t for t in titles))
        self.assertEqual(res["web"], [], "passive never touches the web servers")
        self.assertEqual(recon.NET.calls, [])
        self.assertEqual(by["example.edu"]["issuers"], ["Let's Encrypt"])
        self.assertEqual(res["certificates"], len(CT))
        self.assertEqual(res["wildcards"], ["example.edu"])
        self.assertTrue(any("wildcard certificate" in f["title"] for f in res["findings"]))

    # -------------------------------------------------------------- the gate
    def test_a_full_scan_of_a_domain_you_have_not_proved_you_own_is_refused(self):
        r = self.client.post("/api/recon/scan", headers=self.h, json={"domain": "example.edu", "mode": "full"})
        self.assertEqual(r.status_code, 403, r.text)
        self.assertIn("proved", r.json()["detail"])
        self.client.post("/api/recon/domains", headers=self.h, json={"domain": "example.edu"})
        self.assertEqual(self.client.post("/api/recon/scan", headers=self.h, json={"domain": "example.edu", "mode": "full"}).status_code, 403, "added is not verified")
        bad = self.client.post("/api/recon/domains/example.edu/verify", headers=self.h)
        self.assertEqual(bad.status_code, 422, "no record published yet")
        # verifying checks two fixed, narrow paths (the same kind of check Google/ACME domain verification makes) but never
        # the attacker's path list, and a failed verification must not have scanned anything
        self.assertEqual({(h, p) for h, p, _ in recon.NET.calls}, {("example.edu", recon.FILE_PATH), ("example.edu", "")})
        self.assertFalse(any(p not in (recon.FILE_PATH, "") for _, p, _ in recon.NET.calls))

    def test_the_verification_record_is_the_same_each_time_and_differs_per_domain(self):
        a = self.client.post("/api/recon/domains", headers=self.h, json={"domain": "example.edu"}).json()["methods"]["dns"]["value"]
        again = self.client.post("/api/recon/domains", headers=self.h, json={"domain": "example.edu"}).json()["methods"]["dns"]["value"]
        b = self.client.post("/api/recon/domains", headers=self.h, json={"domain": "other.example"}).json()["methods"]["dns"]["value"]
        self.assertEqual(a, again)
        self.assertNotEqual(a, b)
        self.assertEqual(self.client.post("/api/recon/domains", headers=self.h, json={"domain": "not a domain"}).status_code, 422)
        self.assertEqual(self.client.post("/api/recon/domains", headers=self.h, json={"domain": "10.0.0.1"}).status_code, 422, "no IP addresses")

    def test_three_ways_to_prove_control_and_the_token_is_the_same_in_each(self):
        row = self.client.post("/api/recon/domains", headers=self.h, json={"domain": "example.edu"}).json()
        token = row["methods"]["dns"]["value"]
        self.assertIn(token, row["methods"]["file"]["content"])
        self.assertIn(token, row["methods"]["meta"]["tag"])
        self.assertEqual(row["methods"]["file"]["url"], f"http(s)://example.edu/{recon.FILE_PATH}")

    def test_verifying_by_a_file_in_the_web_root(self):
        secret = b"test-secret"
        token = recon.token_for("example.edu", secret)

        def site_with_file(host, path, scheme):
            if path == recon.FILE_PATH:
                return resp(200, token.encode(), {"Content-Type": "text/plain"})
            return resp(404)
        recon.NET = FakeNet(site_with_file)
        self.assertEqual(recon.verify_dns("example.edu", secret), False)
        self.assertEqual(recon.verify_file("example.edu", secret), True)
        self.assertEqual(recon.verify("example.edu", secret), "file")

    def test_verifying_by_a_meta_tag_on_the_homepage(self):
        secret = b"another-secret"
        token = recon.token_for("example.edu", secret)

        def site_with_meta(host, path, scheme):
            if path == "":
                return resp(200, f'<html><head><meta name="{recon.META_NAME}" content="{token}"></head></html>'.encode(), {"Content-Type": "text/html"})
            return resp(404)
        recon.NET = FakeNet(site_with_meta)
        self.assertEqual(recon.verify_meta("example.edu", secret), True)
        self.assertEqual(recon.verify("example.edu", secret), "meta")

    def test_a_wrong_or_missing_proof_verifies_nothing(self):
        recon.NET = FakeNet(lambda host, path, scheme: resp(404))
        self.assertIsNone(recon.verify("example.edu", b"x"))
        self.assertFalse(recon.verify_file("example.edu", b"x"))
        self.assertFalse(recon.verify_meta("example.edu", b"x"))

    # -------------------------------------------------------------- demo targets
    def test_a_public_demo_target_allows_a_full_scan_without_being_added_or_verified(self):
        self.assertTrue(recon.DEMO_TARGETS)
        demo = next(iter(recon.DEMO_TARGETS))
        self.assertNotIn(demo, {d["domain"] for d in self.client.get("/api/recon/domains", headers=self.h).json()["domains"]}, "not added")
        r = self.client.post("/api/recon/scan", headers=self.h, json={"domain": demo, "mode": "full", "hosts": [demo]})
        self.assertEqual(r.status_code, 200, r.text)
        listed = self.client.get("/api/recon/demo-targets").json()["targets"]
        self.assertTrue(any(t["domain"] == demo and t["about"] for t in listed))

    def test_a_domain_not_on_the_demo_list_still_needs_verification(self):
        self.assertNotIn("unrelated-site.example", recon.DEMO_TARGETS)
        r = self.client.post("/api/recon/scan", headers=self.h, json={"domain": "unrelated-site.example", "mode": "full"})
        self.assertEqual(r.status_code, 403)

    # -------------------------------------------------------------- full scan
    def test_a_full_scan_reports_what_answers_and_judges_paths_by_content(self):
        self.add_and_verify()
        r = self.scan(domain="example.edu", mode="full", paths=True, hosts=["example.edu"])
        self.assertEqual(r.status_code, 200, r.text)
        res = r.json()["result"]
        web = next(w for w in res["web"] if w["host"] == "example.edu")
        self.assertTrue(web["reachable"])
        self.assertEqual(web["title"], "Example University")
        self.assertIn("WordPress", web["tech"])
        self.assertIn("HSTS", web["headers_missing"])
        found = {f["path"]: f for p in res["paths"] for f in p["found"]}
        self.assertEqual(found["/.git/HEAD"]["severity"], "critical")
        self.assertEqual(found["/.env"]["severity"], "critical")
        self.assertEqual(found["/admin"]["severity"], "info", "guarded: it is there but answered 403")
        titles = " | ".join(f["title"] for f in res["findings"])
        for want in ("Git repository exposed", "Environment file exposed", "no HSTS header", "expires in 12 days", "announces its software", "dangling", "no security.txt"):
            self.assertIn(want, titles)
        g = res["gathered"]["example.edu"]
        self.assertEqual(g["disallowed"], ["/secret-admin/"])
        self.assertTrue(res["summary"]["severity"]["critical"] >= 2)

    def test_the_same_problem_on_several_hosts_is_one_finding_that_names_them(self):
        self.add_and_verify()
        r = self.scan(domain="example.edu", mode="full", paths=False, hosts=["example.edu", "www.example.edu", "lms.example.edu"])
        fs = r.json()["result"]["findings"]
        hsts = [f for f in fs if "HSTS" in f["title"]]
        self.assertEqual(len(hsts), 1, "one finding, not one per host")
        self.assertEqual(sorted(hsts[0]["hosts"]), ["example.edu", "lms.example.edu", "www.example.edu"])
        self.assertTrue(hsts[0]["title"].startswith("3 hosts"))
        self.assertLess(len(fs), 15)

    def test_a_site_that_answers_200_to_everything_produces_no_false_findings(self):
        self.add_and_verify()
        recon.NET = FakeNet(catch_all)
        r = self.scan(domain="example.edu", mode="full", paths=True, hosts=["example.edu"])
        res = r.json()["result"]
        self.assertEqual([f for p in res["paths"] for f in p["found"]], [], "the catch-all page is not a finding")

    # -------------------------------------------------------------- safety
    def test_a_name_that_points_inside_is_never_contacted(self):
        recon.public_ips = self._pub
        old = socket.getaddrinfo
        try:
            for ip in ("10.0.0.5", "127.0.0.1", "169.254.169.254", "192.168.1.1", "::1"):
                socket.getaddrinfo = lambda *a, _ip=ip, **k: [(2, 1, 6, "", (_ip, 0))]
                with self.assertRaises(recon.Refused, msg=ip):
                    recon.public_ips("sneaky.example.edu")
            socket.getaddrinfo = lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 0)), (2, 1, 6, "", ("10.0.0.5", 0))]
            with self.assertRaises(recon.Refused, msg="one internal address among public ones is enough to refuse"):
                recon.public_ips("mixed.example.edu")
        finally:
            socket.getaddrinfo = old
        recon.NET = FakeNet(site)
        recon.public_ips = lambda h: (_ for _ in ()).throw(recon.Refused("internal"))
        out = recon.probe_host("intranet.example.edu", recon.Budget(10))
        self.assertFalse(out["reachable"])
        self.assertEqual(recon.NET.calls, [], "no request was made")

    def test_the_request_budget_stops_a_scan(self):
        b = recon.Budget(3)
        self.assertEqual([b.take() for _ in range(5)], [True, True, True, False, False])
        recon.NET = FakeNet(site)
        d = recon.discover_paths("example.edu", "https", recon.Budget(5), lambda: False)
        self.assertLessEqual(len(recon.NET.calls), 5)

    def test_viewers_cannot_scan_and_one_scan_per_domain_runs_at_a_time(self):
        self.client.post("/api/users", headers=self.h, json={"username": "recview", "password": "Str0ng!Passw0rd", "role": "viewer"})
        from fastapi.testclient import TestClient
        from app.main import app
        from test_api import H
        v = TestClient(app)
        r = v.post("/api/auth/login", json={"username": "recview", "password": "Str0ng!Passw0rd"})
        h = {**H, "x-csrf-token": r.json()["user"]["csrf"]}
        self.assertEqual(v.post("/api/recon/scan", headers=h, json={"domain": "example.edu"}).status_code, 403)
        self.assertEqual(v.get("/api/recon/domains").status_code, 200)
        recon.SCANS["x"] = {"id": "x", "domain": "example.edu", "state": "running", "started": time.time()}
        self.assertEqual(self.client.post("/api/recon/scan", headers=self.h, json={"domain": "example.edu"}).status_code, 409)

    def test_results_survive_in_the_history(self):
        r = self.scan(domain="example.edu", mode="passive")
        sid = r.json()["id"]
        recon.SCANS.clear()
        again = self.client.get(f"/api/recon/scans/{sid}")
        self.assertEqual(again.status_code, 200)
        self.assertEqual(again.json()["result"]["summary"]["subdomains"], 5)
        self.assertTrue(any(s["id"] == sid for s in self.client.get("/api/recon/scans").json()["scans"]))


class Unit(unittest.TestCase):
    def test_tokens_depend_on_the_secret(self):
        self.assertNotEqual(recon.token_for("a.example", b"one"), recon.token_for("a.example", b"two"))
        self.assertTrue(recon.token_for("a.example", crypto.pepper()).startswith("aegis-verify="))


if __name__ == "__main__":
    unittest.main()


class RealHttp(unittest.TestCase):
    """The real request code, against a tiny web server on this computer: what it reads, what it refuses to follow, and how it handles a big or broken answer."""

    @classmethod
    def setUpClass(cls):
        import http.server
        import threading

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path == "/redir":
                    self.send_response(302)
                    self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                    self.end_headers()
                elif self.path == "/.git/HEAD":
                    body = b"ref: refs/heads/main\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Server", "Lab/1.0")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/big":
                    self.send_response(200)
                    self.send_header("Content-Length", str(5_000_000))
                    self.end_headers()
                    try:
                        self.wfile.write(b"x" * 5_000_000)
                    except OSError:
                        pass
                else:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()

        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.net = recon.Net()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_it_reads_status_headers_and_body(self):
        r = self.net.get("lab.example", ".git/HEAD", "http", "127.0.0.1", self.port)
        self.assertEqual((r["status"], r["body"], r["headers"]["server"]), (200, b"ref: refs/heads/main\n", "Lab/1.0"))
        self.assertEqual(self.net.get("lab.example", "nothing", "http", "127.0.0.1", self.port)["status"], 404)

    def test_a_redirect_is_reported_and_never_followed(self):
        r = self.net.get("lab.example", "redir", "http", "127.0.0.1", self.port)
        self.assertEqual(r["status"], 302)
        self.assertIn("169.254.169.254", r["headers"]["location"], "the address is reported, but nothing was fetched from it")

    def test_a_huge_answer_is_cut_off(self):
        r = self.net.get("lab.example", "big", "http", "127.0.0.1", self.port)
        self.assertLessEqual(len(r["body"]), recon.BODY_CAP)

    def test_a_closed_port_and_a_bad_certificate_are_errors_not_crashes(self):
        import socket as s
        closed = s.socket()
        closed.bind(("127.0.0.1", 0))
        p = closed.getsockname()[1]
        closed.close()
        self.assertEqual(self.net.get("lab.example", "", "http", "127.0.0.1", p)["status"], 0)
        r = self.net.get("lab.example", "", "https", "127.0.0.1", self.port)  # a plain-HTTP server speaking to a TLS client
        self.assertEqual(r["status"], 0)
        self.assertTrue(r["error"])
