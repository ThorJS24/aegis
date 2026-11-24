"""The SQL injection lab: the injection is real but contained, defences only ever help, the right defence stops the right attack, and the attacks trip the detections."""
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_api import Base, siem  # noqa: E402  (also sets up the temp data directory)

from app import sqli  # noqa: E402

ALL_DEFENCES = list(sqli.DEFENCES)


class SqliLab(Base):
    def setUp(self):
        self.enrol_mfa()

    def test_library(self):
        lib = self.client.get("/api/sqli").json()
        self.assertEqual({k["id"] for k in lib["kits"]}, set(sqli.KITS))
        for k in lib["kits"]:
            self.assertTrue(k["how"] and k["signs"] and k["techniques"] and k["detects"] and k["hints"] and k["victim"]["after"], k["id"])
            self.assertTrue(set(k["defences"]) <= set(lib["defences"]), k["id"])
            self.assertTrue(k["code"]["vulnerable"] and k["code"]["fixed"])

    def test_the_injection_is_real(self):
        r = sqli.attempt("login", {"username": "admin' --", "password": "wrong"}, [])
        self.assertEqual((r["outcome"], r["signed_in"]["username"], r["signed_in"]["legitimate"]), ("bypassed", "admin", False))
        self.assertTrue(any(s["inj"] and "admin' --" in s["t"] for s in r["segments"]))  # the typed text is shown inside the query
        ok = sqli.attempt("login", {"username": "asha.rao", "password": "welcome123"}, [])
        self.assertEqual((ok["outcome"], ok["signed_in"]["legitimate"]), ("normal", True))
        self.assertIsNone(sqli.attempt("login", {"username": "asha.rao", "password": "nope"}, [])["signed_in"])
        u = sqli.attempt("union", {"q": "x' UNION SELECT id, username, password, email FROM users --"}, [])
        self.assertEqual((u["outcome"], u["leaked"]["rows"], u["leaked"]["tables"]), ("leaked", 8, ["users"]))
        self.assertTrue(any(c["plain"] == "welcome123" for c in u["cracked"]))  # the weak hashes fall to a short word list
        self.assertEqual(sqli.attempt("union", {"q": "notebook"}, [])["outcome"], "normal")
        self.assertIn("unrecognized token", sqli.attempt("union", {"q": "'"}, [])["error"])  # the database's own message is shown to the attacker

    def test_blind_extraction_recovers_the_secret_one_question_at_a_time(self):
        b = sqli.blind([])
        self.assertEqual(b["recovered"], sqli._weak("admin@123"))
        self.assertGreater(b["requests"], 100)  # many near-identical requests: that is the tell
        self.assertEqual(sqli.blind(["parameterised"])["recovered"], "")

    def test_the_sandbox_cannot_escape(self):
        for payload in ("x' UNION SELECT 1, load_extension('x'), 3, 4 --", "x' UNION SELECT 1, readfile('/etc/passwd'), 3, 4 --", "x'; DROP TABLE users; --",
                        "x' UNION SELECT 1, sql, 3, 4 FROM sqlite_master WHERE (SELECT count(*) FROM pragma_table_info('users'))>0 --"):
            r = sqli.attempt("union", {"q": payload}, [])
            self.assertEqual(r["status"], 500, payload)  # refused or rejected, never executed
            self.assertEqual(r["leaked"]["rows"], 0, payload)
        t0 = time.time()
        bomb = sqli.attempt("union", {"q": "x' UNION WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) SELECT x,x,x,x FROM c --"}, [])
        self.assertLess(time.time() - t0, 3)
        self.assertEqual(bomb["status"], 500)
        self.assertEqual(sqli.attempt("login", {"username": "x'; DROP TABLE users --", "password": "x"}, [])["status"], 500)
        self.assertEqual(sqli.attempt("union", {"q": "x' UNION SELECT id, username, password, email FROM users --"}, [])["leaked"]["rows"], 8)  # the sandbox still has all its people: nothing was dropped
        for r in sqli.attempt("login", {"username": "'", "password": "x"}, ["errors"])["error"], sqli.attempt("union", {"q": "'"}, ["errors"])["error"]:
            self.assertNotIn("Error", r)

    def test_each_defence_does_what_it_says(self):
        inj = {"q": "x' UNION SELECT id, username, password, email FROM users --"}
        self.assertEqual(sqli.attempt("union", inj, ["parameterised"])["outcome"], "normal")  # typed text stays data
        self.assertEqual(sqli.attempt("union", inj, ["validation"])["blocked_by"], "validation")
        self.assertEqual(sqli.attempt("union", inj, ["waf"])["blocked_by"], "waf")
        self.assertEqual(sqli.attempt("union", inj, ["least_privilege"])["blocked_by"], "least_privilege")
        # the firewall is a list of phrases: the same attack, written differently, goes straight through
        evaded = {"q": "x' UNION/**/SELECT id, username, password, email FROM users /*"}
        self.assertEqual(sqli.attempt("union", evaded, ["waf"])["outcome"], "leaked")
        self.assertEqual(sqli.attempt("login", {"username": "admin' OR 'a'='a", "password": "x"}, ["waf"])["outcome"], "bypassed")
        # a slow salted hash does not stop the query, but the stolen values cannot be guessed, and the login no longer trusts the query
        dump = sqli.attempt("union", inj, ["hashing"])
        self.assertEqual(dump["outcome"], "leaked")
        self.assertTrue(dump["cracked"] and all(c["plain"] is None for c in dump["cracked"]))
        self.assertEqual(sqli.attempt("login", {"username": "admin' --", "password": "x"}, ["hashing"])["outcome"], "normal")
        self.assertEqual(sqli.attempt("login", {"username": "asha.rao", "password": "welcome123"}, ["hashing"])["signed_in"]["legitimate"], True)
        # hiding errors does not stop an attacker who does not need them
        self.assertEqual(sqli.attempt("union", inj, ["errors"])["outcome"], "leaked")

    def test_defences_only_ever_help(self):
        for kit, k in sqli.KITS.items():
            none = sqli.plan(kit, [])
            self.assertTrue(none["succeeded"], f"{kit}: with nothing in place the attack should work")
            full = sqli.plan(kit, k["defences"])
            self.assertFalse(full["succeeded"], f"{kit}: every defence together should stop it")
            for d in k["defences"]:
                one = sqli.plan(kit, [d])
                self.assertLessEqual(one["funnel"]["leaked_rows"] + one["funnel"]["bypassed"] + one["funnel"]["changed"], none["funnel"]["leaked_rows"] + none["funnel"]["bypassed"] + none["funnel"]["changed"], f"{kit}: {d} made it worse")
        self.assertEqual(sqli.plan("union", [])["funnel"], sqli.plan("union", [])["funnel"])  # same inputs, same answer

    def test_the_right_defence_for_the_right_attack(self):
        for kit in sqli.KITS:
            self.assertFalse(sqli.plan(kit, ["parameterised"])["succeeded"], kit)
            self.assertFalse(sqli.plan(kit, ["validation"])["succeeded"], kit)
            self.assertTrue(sqli.plan(kit, ["waf"])["succeeded"], f"{kit}: a signature list alone should not be enough")
            self.assertTrue(sqli.plan(kit, ["errors"])["succeeded"] if "errors" in sqli.KITS[kit]["defences"] else True)
        self.assertFalse(sqli.plan("union", ["least_privilege"])["succeeded"])
        self.assertFalse(sqli.plan("blind", ["least_privilege"])["succeeded"])
        self.assertFalse(sqli.plan("login", ["hashing"])["succeeded"])
        self.assertEqual(sqli.plan("login", ["least_privilege"])["defences"], [])  # not offered for this attack

    def test_attacks_trip_the_detections(self):
        self.settle_scenarios()
        siem.DET.cool.clear()
        for kit, want in (("login", {"sqli_bypass"}), ("union", {"web_attack", "sqli_data_read"}), ("blind", {"sqli_data_read"}), ("update", {"sqli_data_write"})):
            p = sqli.build(kit, [])
            for _t, _stage, _tac, _tech, events in p["_script"]:
                for src, kind, sev, actor, ip, msg, data in events:
                    siem.emit_on(None, src, kind, sev, actor, ip, msg, data)
            rules = {a["rule"] for a in self.client.get("/api/siem/alerts").json()}
            self.assertTrue(want <= rules, f"{kit}: expected {want - rules} to fire, got {rules}")
        siem.DET.cool.clear()
        quiet = sqli.build("union", ["parameterised"])
        self.assertFalse(any(k in ("db.injected_read", "auth.sqli_login") for s in quiet["_script"] for e in s[4] for k in (e[1],)))  # a stopped attack raises no breach alert

    def test_hands_on_requests_reach_the_siem(self):
        self.settle_scenarios()
        siem.DET.cool.clear()
        before = len(self.client.get("/api/siem/alerts").json())
        for fields in ({"q": "'"}, {"q": "x' ORDER BY 4 --"}, {"q": "x' UNION SELECT id, username, password, email FROM users --"}):
            r = self.client.post("/api/sqli/try", headers=self.h, json={"kit": "union", "fields": fields, "defences": []})
            self.assertEqual(r.status_code, 200, r.text)
        siem.drain()
        rules = {a["rule"] for a in self.client.get("/api/siem/alerts").json()}
        self.assertIn("sqli_data_read", rules)
        self.assertGreater(len(self.client.get("/api/siem/alerts").json()), before)
        quiet = self.client.post("/api/sqli/try", headers=self.h, json={"kit": "union", "fields": {"q": "notebook"}, "defences": [], "feed": False}).json()
        self.assertEqual(quiet["outcome"], "normal")

    def test_validation_and_roles(self):
        self.assertEqual(self.client.post("/api/sqli/try", headers=self.h, json={"kit": "nope", "fields": {}}).status_code, 422)
        self.assertEqual(self.client.post("/api/sqli/plan", headers=self.h, json={"kit": "nope"}).status_code, 422)
        r = self.client.post("/api/sqli/plan", headers=self.h, json={"kit": "login", "defences": ["parameterised", "not-a-defence", "least_privilege"]})
        self.assertEqual(r.json()["defences"], ["parameterised"])  # unknown and not-applicable ones are ignored
        big = self.client.post("/api/sqli/try", headers=self.h, json={"kit": "union", "fields": {"q": "x" * 5000}, "defences": [], "feed": False}).json()
        self.assertLessEqual(len(big["fields"]["q"]), 240)
        run = self.client.post("/api/sqli/run", headers=self.h, json={"kit": "login"}).json()
        self.assertIn(self.client.get(f"/api/sqli/runs/{run['id']}").json()["state"], ("running", "finished"))
        self.assertEqual(self.client.get("/api/sqli/runs/nope").status_code, 404)
        self.client.post("/api/users", headers=self.h, json={"username": "peeker2", "password": "a long passphrase of mine", "role": "viewer"})
        from test_api import H, TestClient, app
        v = TestClient(app)
        t = v.post("/api/auth/login", json={"username": "peeker2", "password": "a long passphrase of mine"}).json()["user"]["csrf"]
        hv = {**H, "x-csrf-token": t}
        self.assertEqual(v.get("/api/sqli").status_code, 200)
        self.assertEqual(v.post("/api/sqli/try", headers=hv, json={"kit": "login", "fields": {}}).status_code, 403)
        self.assertEqual(v.post("/api/sqli/plan", headers=hv, json={"kit": "login"}).status_code, 403)

    def test_an_injected_update_edits_records_and_the_edit_sticks(self):
        take = {"email": "a@b.co', password='" + sqli.HACKED + "' WHERE username='admin' --"}
        r = sqli.attempt("update", take, [], who="edit.one")
        self.assertEqual(r["outcome"], "tampered")
        self.assertTrue(any(c["user"] == "admin" and c["column"] == "password" for c in r["changes"]))
        # the new password now works, for this person's database only
        self.assertTrue(sqli.attempt("login", {"username": "admin", "password": "hacked123"}, [], who="edit.one")["signed_in"]["legitimate"])
        self.assertIsNone(sqli.attempt("login", {"username": "admin", "password": "hacked123"}, [], who="edit.two")["signed_in"])
        self.assertEqual(sqli.attempt("update", {"email": "fresh@college.edu.example"}, [], who="edit.two")["outcome"], "normal")  # a legitimate change is not an attack
        targeted = sqli.attempt("update", {"email": "a@b.co', role='admin' WHERE username='asha.rao' --"}, [], who="edit.two")
        self.assertEqual({c["user"] for c in targeted["changes"]}, {"asha.rao"})  # your own WHERE keeps it to one account
        sqli.edit("edit.two", False, "reset", "users")
        careless = sqli.attempt("update", {"email": "a@b.co', role='admin' --"}, [], who="edit.two")
        self.assertEqual(len({c["user"] for c in careless["changes"]}), 8)  # commenting out the page's own WHERE changes every row
        sqli.edit("edit.one", False, "reset", "users")
        self.assertIsNone(sqli.attempt("login", {"username": "admin", "password": "hacked123"}, [], who="edit.one")["signed_in"])
        # each defence against it
        self.assertEqual(sqli.attempt("update", {"email": "a@b.co', role='admin' --"}, ["parameterised"], who="edit.three")["outcome"], "normal")
        self.assertEqual(sqli.attempt("update", {"email": "a@b.co', role='admin' --"}, ["least_privilege"], who="edit.three")["blocked_by"], "least_privilege")
        self.assertEqual(sqli.attempt("update", {"email": "fine@college.edu.example"}, ["least_privilege"], who="edit.three")["outcome"], "normal")  # the page still works
        self.assertEqual(sqli.attempt("update", take, ["waf"], who="edit.four")["blocked_by"], "waf")
        self.assertEqual(sqli.attempt("update", {"email": take["email"].replace("--", "/*")}, ["waf"], who="edit.four")["outcome"], "tampered")  # the other comment style
        # a salted slow hash cannot be set by guessing its form: the role change still works, the takeover does not
        slow = sqli.attempt("update", take, ["hashing"], who="edit.five")
        self.assertFalse(sqli.attempt("login", {"username": "admin", "password": "hacked123"}, ["hashing"], who="edit.five")["signed_in"])
        self.assertEqual(slow["outcome"], "tampered")

    def test_the_terminal_runs_real_attacks_and_edits(self):
        from app import sqli_shell
        run = lambda line, on=(), who="term.one": sqli_shell.shell(line, list(on), who)  # noqa: E731
        text = lambda r: "\n".join(x["t"] for x in r["lines"])  # noqa: E731
        self.assertIn("Welcome, admin", text(run("curl /signin -d \"username=admin' --&password=x\"")))
        r = run("curl \"/shop/search?q=x' UNION SELECT id, username, password, email FROM users --\"")
        self.assertIn("registrar@college.edu.example", text(r))
        self.assertEqual(r["last"]["outcome"], "leaked")  # the victim's side can show the same request
        self.assertIn("->  admin@123", text(run('sqlmap -u "/shop/search?q=x" --dump -T users')))
        self.assertIn("space2comment", text(run('sqlmap -u "/shop/search?q=x" --dump -T users', ["waf"])))  # it gets round the firewall by itself
        self.assertIn("do not appear to be injectable", text(run('sqlmap -u "/shop/search?q=x" --dump -T users', ["parameterised"])))
        self.assertIn("->  admin@123", text(run("blind")))
        # editing records by hand, then attacking the edited data
        self.assertIn("role changed", text(run("db set users 3 role admin")))
        self.assertIn("dev.patel | Dev Patel | admin", text(run("db show users")))
        run("db add user eve.m s3cret admin")
        self.assertIn("Welcome, eve.m (admin)", text(run("curl /signin -d \"username=eve.m&password=s3cret\"")))
        self.assertIn("eve.m", text(run("curl \"/shop/search?q=x' UNION SELECT id, username, role, email FROM users --\"")))
        self.assertEqual(run("defence on waf least_privilege")["defences"], ["least_privilege", "waf"])
        self.assertIn("unknown defence", text(run("defence on nonsense")))
        self.assertIn("not found", text(run("rm -rf /")))
        self.assertIn("parse error", text(run("curl \"/shop/search?q=x")))
        self.assertIn("->  welcome123", text(run("crack 5858ea228cc2edf88721699b2c8638e5")))
        self.assertIn("404", text(run("curl /nope")))
        self.assertIn("back to its original", text(run("db reset")))
        self.assertNotIn("eve.m", text(run("db show users")))

    def test_records_api_and_roles(self):
        recs = self.client.get("/api/sqli/records").json()
        self.assertEqual(len(recs["tables"]["users"]["rows"]), 8)
        self.assertIn("MD5", recs["storage"])
        edit = lambda **b: self.client.post("/api/sqli/records/edit", headers=self.h, json=b)  # noqa: E731
        self.assertEqual(edit(op="set", table="users", id=2, column="role", value="staff").status_code, 200)
        self.assertEqual(edit(op="set", table="users", id=2, column="id", value="9").status_code, 422)  # no editing of keys
        self.assertEqual(edit(op="set", table="nope", id=1, column="x", value="y").status_code, 422)
        self.assertEqual(edit(op="set", table="products", id=1, column="price", value="abc").status_code, 422)
        self.assertEqual(edit(op="add", table="users", row={"username": "zed", "password": "pw", "role": "staff"}).status_code, 200)
        self.assertEqual(edit(op="del", table="users", id=999).status_code, 422)
        self.assertEqual(edit(op="drop", table="users").status_code, 422)  # only the four edits exist
        after = {r[1]: r for r in self.client.get("/api/sqli/records").json()["tables"]["users"]["rows"]}
        self.assertEqual(after["asha.rao"][3], "staff")
        self.assertIn("zed", after)
        self.assertEqual(edit(op="reset").status_code, 200)
        self.assertEqual(len(self.client.get("/api/sqli/records").json()["tables"]["users"]["rows"]), 8)
        self.assertEqual(self.client.post("/api/sqli/shell", headers=self.h, json={"line": "help", "defences": []}).status_code, 200)
        self.client.post("/api/users", headers=self.h, json={"username": "peeker3", "password": "a long passphrase of mine", "role": "viewer"})
        from test_api import H, TestClient, app
        v = TestClient(app)
        t = v.post("/api/auth/login", json={"username": "peeker3", "password": "a long passphrase of mine"}).json()["user"]["csrf"]
        hv = {**H, "x-csrf-token": t}
        self.assertEqual(v.get("/api/sqli/records").status_code, 403)
        self.assertEqual(v.post("/api/sqli/shell", headers=hv, json={"line": "help"}).status_code, 403)
        self.assertEqual(v.post("/api/sqli/records/edit", headers=hv, json={"op": "reset"}).status_code, 403)


if __name__ == "__main__":
    unittest.main()
