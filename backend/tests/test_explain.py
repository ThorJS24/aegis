"""Architecture explorer: the introspection endpoints are read-only and truthful, and the shield walkthrough still matches shield.py."""
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ["SECUREAPP_DATA"] = tempfile.mkdtemp()
os.environ["SECUREAPP_SIM"] = "0"
os.environ["SECUREAPP_SYNC_INGEST"] = "1"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pyotp  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import audit, config, crypto, db, explain, shield  # noqa: E402
from app.main import app  # noqa: E402

crypto.ROUNDS = 4
PW = "Str0ng!Passw0rd"
ROOT = Path(__file__).resolve().parents[2]


class Explain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init()
        conn = db.connect()
        for table in ("sessions", "users", "org", "audit"):  # other test modules in the same run may already have set up
            conn.execute(f"DELETE FROM {table}")
        conn.commit()
        conn.close()
        shield.reset()
        explain.clear_cache()
        cls.ctx = TestClient(app)
        cls.c = cls.ctx.__enter__()
        r = cls.c.post("/api/auth/setup", json={"username": "boss", "password": PW, "org_name": "Test College", "kind": "college", "demo": False})
        assert r.status_code == 200, r.text
        h = {"x-requested-with": "aegis", "x-csrf-token": r.json()["csrf"]}  # administrators must have a second factor before any other endpoint answers
        secret = cls.c.post("/api/auth/mfa/setup", headers=h).json()["secret"]
        assert cls.c.post("/api/auth/mfa/enable", headers=h, json={"code": pyotp.TOTP(secret).now()}).status_code == 200

    @classmethod
    def tearDownClass(cls):
        cls.ctx.__exit__(None, None, None)

    def test_requires_sign_in(self):
        anon = TestClient(app)
        self.assertEqual(anon.get("/api/explain/schema").status_code, 401)
        self.assertEqual(anon.get("/api/explain/api").status_code, 401)

    def test_schema_lists_tables_columns_and_enforced_links(self):
        d = self.c.get("/api/explain/schema").json()
        by = {t["name"]: t for t in d["tables"]}
        self.assertIn("users", by)
        self.assertIn("alerts", by)
        self.assertTrue(any(c["pk"] for c in by["users"]["columns"]))
        self.assertIn({"col": "user_id", "table": "users", "to": "id"}, by["sessions"]["fks"])
        self.assertTrue(all(t["domain"] for t in d["tables"]))
        self.assertTrue(any(l["from"] == "alerts" and l["to"] == "incidents" for l in d["logical"]))
        self.assertGreaterEqual(by["users"]["rows"], 1)  # tests in this class may add accounts

    def test_schema_never_exposes_row_data(self):
        txt = self.c.get("/api/explain/schema").text
        self.assertNotIn("pw_hash\":\"$2", txt)
        self.assertNotIn("boss", txt)

    def test_api_map_roles_match_the_code(self):
        d = self.c.get("/api/explain/api").json()
        role = {(e["method"], e["path"]): e["role"] for e in d["endpoints"]}
        self.assertEqual(role[("POST", "/api/auth/login")], "public")
        self.assertEqual(role[("GET", "/api/risks")], "viewer")
        self.assertEqual(role[("POST", "/api/siem/simulate")], "analyst")
        self.assertEqual(role[("PUT", "/api/admin/retention")], "admin")
        self.assertGreater(d["count"], 150)
        self.assertTrue(all(e["path"].startswith("/api/") for e in d["endpoints"]))

    def test_every_endpoint_is_listed_once(self):
        d = self.c.get("/api/explain/api").json()["endpoints"]
        keys = [(e["method"], e["path"]) for e in d]
        self.assertEqual(len(keys), len(set(keys)))

    def test_cve_lookup_uses_the_nvd_client(self):
        os.environ["SECUREAPP_NVD_FIXTURE"] = str(ROOT / "tests" / "fixtures" / "nvd_apache_2.4.49.json")
        try:
            d = self.c.get("/api/explain/cve", params={"vendor": "apache", "product": "http_server", "version": "2.4.49"}).json()
        finally:
            del os.environ["SECUREAPP_NVD_FIXTURE"]
        self.assertGreater(d["total"], 0)
        self.assertIn("CVE-2021-41773", {c["id"] for c in d["cves"]})
        self.assertEqual(self.c.get("/api/explain/cve", params={"vendor": "a b", "product": "x", "version": "1"}).status_code, 422)

    def test_explain_endpoints_need_an_analyst(self):
        role = {(e["method"], e["path"]): e["role"] for e in self.c.get("/api/explain/api").json()["endpoints"]}
        for path in ("/api/explain/schema", "/api/explain/api", "/api/explain/cve", "/api/explain/openapi", "/api/explain/live"):
            self.assertEqual(role[("GET", path)], "analyst", path)

    def test_a_viewer_is_refused_the_architecture_and_firmware_endpoints(self):
        h = {"x-requested-with": "aegis", "x-csrf-token": self.c.get("/api/auth/me").json()["csrf"]}
        self.assertEqual(self.c.post("/api/users", headers=h, json={"username": "vera", "password": PW, "role": "viewer"}).status_code, 200)
        v = TestClient(app)
        self.assertEqual(v.post("/api/auth/login", json={"username": "vera", "password": PW}).status_code, 200)
        vh = {"x-requested-with": "aegis", "x-csrf-token": v.get("/api/auth/me").json()["csrf"]}
        for path in ("/api/explain/schema", "/api/explain/api", "/api/explain/openapi", "/api/explain/live", "/api/explain/cve?vendor=a&product=b&version=1"):
            self.assertEqual(v.get(path).status_code, 403, path)
        self.assertEqual(v.get("/api/network").status_code, 200)  # the map itself stays readable
        self.assertEqual(v.get("/api/network/templates").status_code, 200)
        self.assertEqual(v.post("/api/network/firmware/cam", headers=vh).status_code, 403)
        self.assertEqual(v.delete("/api/network/firmware", headers=vh).status_code, 403)

    def test_an_incident_exports_as_an_attack_navigator_layer(self):
        import time as _t
        conn = db.connect()
        cur = conn.execute("INSERT INTO incidents (ts_open, title, severity, status, alert_ids) VALUES (?,?,?,?,?)", (_t.time(), "Phish > login > download", 5, "open", "[]"))
        iid = cur.lastrowid
        for off, title, sev, tac, tech in ((0, "Phish click", 4, "Initial Access", "T1566"), (60, "Bulk download", 5, "Exfiltration", "T1530")):
            conn.execute("INSERT INTO alerts (ts, rule, title, severity, tactic, technique, summary, incident_id, sim) VALUES (?,?,?,?,?,?,?,?,?)", (_t.time() + off, "r", title, sev, tac, tech, "s", iid, 1))
        conn.commit()
        conn.close()
        r = self.c.get(f"/api/incidents/{iid}/navigator")
        self.assertEqual(r.status_code, 200)
        self.assertIn("attachment", r.headers["content-disposition"])
        self.assertIn(f"aegis-incident-{iid}-attack-layer.json", r.headers["content-disposition"])
        d = r.json()
        self.assertEqual([t["techniqueID"] for t in d["techniques"]], ["T1566", "T1530"])
        self.assertEqual(d["domain"], "enterprise-attack")
        self.assertEqual(self.c.get("/api/incidents/99999/navigator").status_code, 404)

    def test_row_counts_are_cached_for_seconds_and_structure_for_minutes(self):
        explain.clear_cache()
        first = self.c.get("/api/explain/schema").json()
        n = {t["name"]: t["rows"] for t in first["tables"]}["tasks"]
        conn = db.connect()
        conn.execute("INSERT INTO tasks (title, created) VALUES ('cache probe', ?)", (time.time(),))
        conn.commit()
        conn.close()
        again = self.c.get("/api/explain/schema").json()
        self.assertEqual({t["name"]: t["rows"] for t in again["tables"]}["tasks"], n, "served from the cache within its lifetime")
        self.assertEqual(first["rows_as_of"], again["rows_as_of"])
        explain.clear_cache()
        fresh = self.c.get("/api/explain/schema").json()
        self.assertEqual({t["name"]: t["rows"] for t in fresh["tables"]}["tasks"], n + 1, "and live again once the cache is cleared")
        self.assertTrue(all(isinstance(t["rows"], int) for t in fresh["tables"]), "every table is counted in the single query")

    def test_looking_at_the_architecture_is_audited_once_an_hour_per_person(self):
        explain.clear_cache()
        def rows():
            r = self.c.get("/api/audit?limit=200").json()["rows"]
            return [x for x in r if x["event"] == "access.architecture_viewed" and "database schema" in x["detail"]]
        before = len(rows())
        self.c.get("/api/explain/schema")
        self.c.get("/api/explain/schema")
        self.c.get("/api/explain/live")  # gauges poll every two seconds and are not logged at all
        after = rows()
        self.assertEqual(len(after), before + 1, "two views, one entry")
        self.assertEqual(after[0]["category"], "Access Control")

    def test_openapi_export_and_response_shapes(self):
        spec = self.c.get("/api/explain/openapi").json()
        self.assertTrue(all(p.startswith("/api/") for p in spec["paths"]))
        eps = {(e["method"], e["path"]): e for e in self.c.get("/api/explain/api").json()["endpoints"]}
        self.assertTrue(all("response_fields" in e for e in eps.values()))  # most routes return plain dicts, so the UI infers the shape from a real response

    def test_live_gauges_count_requests(self):
        shield.flush_gauges()  # with Redis the counters are shared once a second by a background thread; share them now rather than wait
        a = self.c.get("/api/explain/live").json()
        for _ in range(5):
            self.c.get("/api/meta")
        shield.flush_gauges()
        b = self.c.get("/api/explain/live").json()
        self.assertGreaterEqual(b["shield"]["requests"] - a["shield"]["requests"], 5)
        self.assertIn("queue", b)

    def test_templates_are_read_only_and_scored(self):
        before = self.c.get("/api/network").json()["nodes"]
        t = self.c.get("/api/network/templates").json()
        self.assertGreater(t["segmented"]["score"], t["flat"]["score"])
        self.assertEqual(self.c.get("/api/network").json()["nodes"], before)

    def test_firmware_update_counts_and_is_audited(self):
        h = {"x-requested-with": "aegis", "x-csrf-token": self.c.get("/api/auth/me").json()["csrf"]}
        self.c.post("/api/network/template/flat", headers=h)
        n0 = self.c.get("/api/network").json()
        fw = [f for f in n0["analysis"]["findings"] if "outdated firmware" in f["title"]]
        self.assertEqual(len(fw), 1)
        victim = fw[0]["nodes"][0]
        n1 = self.c.post(f"/api/network/firmware/{victim}", headers=h).json()
        self.assertIn(victim, n1["patched"])
        left = [f for f in n1["analysis"]["findings"] if "outdated firmware" in f["title"]]
        self.assertTrue(not left or victim not in left[0]["nodes"])
        self.assertGreaterEqual(n1["analysis"]["score"], n0["analysis"]["score"])
        rows = self.c.get("/api/audit?limit=30").json()
        rows = rows if isinstance(rows, list) else rows.get("rows", rows.get("items", []))
        self.assertTrue(any("firmware_updated" in str(r) for r in rows), "the update must be in the audit trail")
        self.assertEqual(self.c.post("/api/network/firmware/nope", headers=h).status_code, 404)
        n2 = self.c.delete("/api/network/firmware", headers=h).json()
        self.assertEqual(n2["patched"], [])
        self.c.post("/api/network/template/segmented", headers=h)
        self.assertEqual(self.c.get("/api/network").json()["patched"], [])

    def test_shield_walkthrough_matches_shield_py(self):
        """The Tech stack page narrates these numbers and signature classes. If they change, update ShieldPipeline.tsx."""
        src_cfg = (ROOT / "backend" / "app" / "config.py").read_text(encoding="utf-8")  # read the defaults from source: other test modules patch the live values
        self.assertIn('"SECUREAPP_RATE_LIMIT", "600"', src_cfg)
        self.assertRegex(src_cfg, r"IDS_STRIKES = 3")
        self.assertRegex(src_cfg, r"BLOCK_SECONDS = 120")
        self.assertEqual(set(shield.SIGNATURES), {"sqli", "xss", "traversal", "cmdi"})
        src = (ROOT / "frontend" / "src" / "components" / "arch" / "ShieldPipeline.tsx").read_text(encoding="utf-8")
        self.assertIn("600 requests per minute", src)
        self.assertIn("Three strikes block the address for two minutes", src)

    def test_every_simulator_scenario_has_a_lesson(self):
        from app import siem
        lessons = (ROOT / "frontend" / "src" / "lib" / "lessons.ts").read_text(encoding="utf-8")
        have = set(re.findall(r'scenario: "(\w+)"', lessons))  # lessons with scenario: "" have no simulator counterpart
        real = {k for k in siem.SCENARIOS if not k.startswith("replay_") and k not in siem.STEP_ONLY}
        self.assertEqual(real, have, "add or remove a lesson when the simulator gains or loses a scenario")


if __name__ == "__main__":
    unittest.main()
