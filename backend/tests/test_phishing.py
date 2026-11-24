"""The phishing library: the outcomes make sense, defences only ever help, and a campaign trips the detections it is meant to."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_api import Base, siem  # noqa: E402  (also sets up the temp data directory)

from app import phishing  # noqa: E402

ALL = list(siem.STAFF)


class PhishingLibrary(Base):
    def setUp(self):
        self.enrol_mfa()

    def test_library_and_roles(self):
        lib = self.client.get("/api/phishing").json()
        self.assertEqual({k["id"] for k in lib["kits"]}, set(phishing.KITS))
        for k in lib["kits"]:
            self.assertTrue(k["how"] and k["signs"] and k["techniques"] and k["detects"], k["id"])
            self.assertTrue(set(k["defences"]) <= set(lib["defences"]), k["id"])
        self.assertEqual(len(lib["staff"]), len(ALL))

    def test_plan_validation(self):
        self.assertEqual(self.client.post("/api/phishing/plan", headers=self.h, json={"kit": "nope", "audience": ALL}).status_code, 422)
        self.assertEqual(self.client.post("/api/phishing/plan", headers=self.h, json={"kit": "harvest", "audience": ["nobody.here"]}).status_code, 422)
        r = self.client.post("/api/phishing/plan", headers=self.h, json={"kit": "harvest", "audience": ALL, "defences": ["passkeys", "not-a-defence"]})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["defences"], ["passkeys"])  # an unknown one is ignored

    def test_defences_only_ever_help(self):
        for kit, k in phishing.KITS.items():
            none = phishing.plan(kit, ALL, [])["funnel"]
            full = phishing.plan(kit, ALL, k["defences"])["funnel"]
            self.assertEqual(full["taken"], 0, f"{kit}: every defence together should stop it")
            self.assertGreaterEqual(none["taken"], full["taken"])
            for d in k["defences"]:
                one = phishing.plan(kit, ALL, [d])["funnel"]
                self.assertLessEqual(one["taken"], none["taken"], f"{kit}: {d} made it worse")
        self.assertEqual(phishing.plan("harvest", ALL, [])["funnel"], phishing.plan("harvest", ALL, [])["funnel"])  # same inputs, same answer

    def test_the_right_defence_for_the_right_attack(self):
        # a code can be relayed, so a second step does not stop the relay; a passkey does
        self.assertTrue(phishing.plan("relay", ALL, [])["funnel"]["taken"] > 0)
        self.assertEqual(phishing.plan("relay", ALL, ["mfa"])["defences"], [])  # not offered for this attack
        self.assertEqual(phishing.plan("relay", ALL, ["passkeys"])["funnel"]["taken"], 0)
        # a plain password page is stopped by a second step
        self.assertEqual(phishing.plan("harvest", ALL, ["mfa"])["funnel"]["taken"], 0)
        # consent phishing ignores both; only controlling consent stops it
        self.assertEqual(phishing.plan("oauth", ALL, ["mfa", "passkeys"])["defences"], [])
        self.assertEqual(phishing.plan("oauth", ALL, ["consent"])["funnel"]["taken"], 0)

    def test_campaign_trips_the_detections(self):
        self.settle_scenarios()
        siem.DET.cool.clear()  # a rule that fired a moment ago in another test would otherwise be held back by its 90-second cool-down
        for kit, want in (("harvest", {"spoofed_mail", "phish_login", "exfil_chain"}), ("relay", {"session_hijack", "mailbox_rule", "phish_login"}), ("oauth", {"risky_oauth"})):
            p = phishing.build(kit, ALL, [])
            for _t, _stage, _tac, _tech, events in p["_script"]:
                for src, kind, sev, actor, ip, msg, data in events:
                    siem.emit_on(None, src, kind, sev, actor, ip, msg, data)
            rules = {a["rule"] for a in self.client.get("/api/siem/alerts").json()}
            self.assertTrue(want <= rules, f"{kit}: expected {want - rules} to fire, got {rules}")

    def test_three_people_on_one_look_alike_site_is_a_campaign(self):
        self.settle_scenarios()
        siem.DET.cool.clear()
        for who in ("a.one", "b.two"):
            siem.ingest("web", "web.credential_post", 3, who, "10.0.0.9", "post", {"domain": "x1.example", "domain_age_days": 1})
        mine = lambda: {a["rule"] for a in self.client.get("/api/siem/alerts").json() if a.get("entity") == "x1.example"}  # noqa: E731
        self.assertNotIn("cred_harvest", mine())  # two is not yet a pattern
        siem.ingest("web", "web.credential_post", 3, "c.three", "10.0.0.9", "post", {"domain": "x1.example", "domain_age_days": 1})
        self.assertIn("cred_harvest", mine())

    def test_run_reports_progress(self):
        r = self.client.post("/api/phishing/run", headers=self.h, json={"kit": "bec", "audience": ALL[:4]})
        self.assertEqual(r.status_code, 200, r.text)
        cid = r.json()["id"]
        got = self.client.get(f"/api/phishing/campaigns/{cid}")
        self.assertEqual(got.status_code, 200)
        self.assertIn(got.json()["state"], ("running", "finished"))
        self.assertEqual(self.client.get("/api/phishing/campaigns/nope").status_code, 404)

    def test_a_viewer_cannot_plan_or_run(self):
        self.client.post("/api/users", headers=self.h, json={"username": "peeker", "password": "a long passphrase of mine", "role": "viewer"})
        from test_api import H, TestClient, app
        v = TestClient(app)
        t = v.post("/api/auth/login", json={"username": "peeker", "password": "a long passphrase of mine"}).json()["user"]["csrf"]
        hv = {**H, "x-csrf-token": t}
        self.assertEqual(v.get("/api/phishing").status_code, 200)
        self.assertEqual(v.post("/api/phishing/plan", headers=hv, json={"kit": "harvest", "audience": ALL}).status_code, 403)
        self.assertEqual(v.post("/api/phishing/run", headers=hv, json={"kit": "harvest", "audience": ALL}).status_code, 403)


if __name__ == "__main__":
    unittest.main()
