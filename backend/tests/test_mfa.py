"""Sign-in beyond the authenticator app: e-mail codes, number-matched push approval, policy, trusted devices, risk and recovery."""
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_api import H, PW, Base, TestClient, app  # noqa: E402  (also sets up the temp data directory)

from app import db, mailtpl, mfa, notify  # noqa: E402

SENT: list = []


def fake_send(cfg, to, subject, text, attachments=(), html=None):
    SENT.append({"to": to, "subject": subject, "text": text, "html": html})


class Mfa(Base):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls._orig = notify.send_mail
        notify.send_mail = fake_send
        conn = db.connect()
        notify.save(conn, {"smtp_host": "smtp.test.invalid", "smtp_from": "aegis@test.invalid"})
        conn.close()

    @classmethod
    def tearDownClass(cls):
        notify.send_mail = cls._orig
        super().tearDownClass()

    def setUp(self):
        self.enrol_mfa()
        SENT.clear()
        conn = db.connect()
        mfa.save_policy(conn, {"min_strength": {"admin": "strong", "analyst": "strong", "viewer": "none"}, "allowed": {"totp": True, "email": True, "push": True, "passkey": True}, "remember_days": 0, "risk_based": True})
        conn.execute("DELETE FROM mfa_challenges")
        conn.commit()
        conn.close()

    # ------------------------------------------------------------ helpers
    def make_user(self, name, role="viewer"):
        r = self.client.post("/api/users", headers=self.h, json={"username": name, "password": PW, "role": role})
        self.assertIn(r.status_code, (200, 409), r.text)

    def session(self, name):
        c = TestClient(app)
        r = c.post("/api/auth/login", json={"username": name, "password": PW})
        self.assertEqual(r.status_code, 200, r.text)
        h = {**H}
        if not r.json().get("mfa_required"):
            h["x-csrf-token"] = r.json()["user"]["csrf"]
        return c, r.json(), h

    def code_from_mail(self):
        self.assertTrue(SENT, "no e-mail was sent")
        return re.search(r"\b(\d{6})\b", SENT[-1]["text"]).group(1)

    def add_email(self, name, address):
        c, _, h = self.session(name)
        r = c.post("/api/auth/email", headers=h, json={"email": address, "password": PW})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(c.post("/api/auth/email/verify", headers=h, json={"code": self.code_from_mail()}).status_code, 200)
        self.assertEqual(c.put("/api/auth/mfa/email", headers=h, json={"enabled": True}).status_code, 200)
        return c, h

    # ------------------------------------------------------------ e-mail codes
    def test_email_code_sign_in_with_a_designed_message(self):
        self.make_user("erin")
        self.add_email("erin", "erin@example.test")
        mail = SENT[-1]
        self.assertTrue(mail["html"] and "<table" in mail["html"] and "color-scheme" in mail["html"], "the message is a designed HTML mail")
        c, body, _ = self.session("erin")
        self.assertTrue(body["mfa_required"])
        self.assertEqual(body["methods"], ["email"])
        SENT.clear()
        self.assertEqual(c.post("/api/auth/mfa/email/send", headers=H).status_code, 200)
        sent = SENT[-1]
        code = self.code_from_mail()
        self.assertIn(code, sent["html"])
        self.assertIn(sent["subject"], f"{code} is your Aegis sign-in code")
        self.assertEqual(c.post("/api/auth/mfa", headers=H, json={"code": "000000", "method": "email"}).status_code, 401)
        r = c.post("/api/auth/mfa", headers=H, json={"code": code, "method": "email"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["user"]["username"], "erin")
        self.assertEqual(c.post("/api/auth/mfa", headers=H, json={"code": code, "method": "email"}).status_code, 401, "a code works once")

    def test_resend_is_throttled_and_the_code_is_not_stored_in_clear(self):
        self.make_user("ella")
        self.add_email("ella", "ella@example.test")
        c, _, _ = self.session("ella")
        SENT.clear()
        self.assertEqual(c.post("/api/auth/mfa/email/send", headers=H).status_code, 200)
        self.assertEqual(c.post("/api/auth/mfa/email/send", headers=H).status_code, 429)
        conn = db.connect()
        row = conn.execute("SELECT secret FROM mfa_challenges WHERE kind='email' ORDER BY created DESC LIMIT 1").fetchone()
        conn.close()
        self.assertNotIn(self.code_from_mail(), row["secret"])

    def test_wrong_codes_expire_the_challenge_after_five_tries(self):
        self.make_user("ezra")
        self.add_email("ezra", "ezra@example.test")
        c, _, _ = self.session("ezra")
        c.post("/api/auth/mfa/email/send", headers=H)
        code = self.code_from_mail()
        for _ in range(5):  # five wrong tries use the code up (and the account locks too)
            c.post("/api/auth/mfa", headers=H, json={"code": "111111", "method": "email"})
        r = c.post("/api/auth/mfa", headers=H, json={"code": code, "method": "email"})
        self.assertNotEqual(r.status_code, 200)

    def test_sending_needs_a_confirmed_address_and_a_mail_server(self):
        self.make_user("evan")
        c, _, h = self.session("evan")
        r = c.post("/api/auth/email", headers=h, json={"email": "not-an-address", "password": PW})
        self.assertEqual(r.status_code, 422)
        self.assertEqual(c.post("/api/auth/email", headers=h, json={"email": "evan@example.test", "password": "wrong"}).status_code, 403)
        self.assertEqual(c.put("/api/auth/mfa/email", headers=h, json={"enabled": True}).status_code, 409, "cannot turn on an unconfirmed address")

    # ------------------------------------------------------------ push with number matching
    def test_push_approval_needs_the_right_number_from_a_signed_in_device(self):
        self.make_user("pia")
        a, _, ha = self.session("pia")
        self.assertEqual(a.put("/api/auth/mfa/push", headers=ha, json={"enabled": True}).status_code, 200)
        b, body, _ = self.session("pia")
        self.assertEqual(body["methods"], ["push"])
        start = b.post("/api/auth/mfa/push/start", headers=H).json()
        pend = a.get("/api/auth/push/pending").json()["requests"]
        self.assertEqual(len(pend), 1)
        self.assertEqual(len(pend[0]["options"]), 3)
        self.assertIn(start["number"], pend[0]["options"])
        self.assertEqual(b.post("/api/auth/mfa", headers=H, json={"method": "push"}).status_code, 409, "not approved yet")
        wrong = next(n for n in pend[0]["options"] if n != start["number"])
        self.assertEqual(a.post(f"/api/auth/push/{pend[0]['id']}/answer", headers=ha, json={"number": wrong}).json()["result"], "denied")
        self.assertEqual(b.get("/api/auth/mfa/push/status").json()["status"], "denied")

        start = b.post("/api/auth/mfa/push/start", headers=H).json()
        pend = a.get("/api/auth/push/pending").json()["requests"]
        self.assertEqual(a.post(f"/api/auth/push/{pend[0]['id']}/answer", headers=ha, json={"number": start["number"]}).json()["result"], "approved")
        r = b.post("/api/auth/mfa", headers=H, json={"method": "push"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["user"]["username"], "pia")

    def test_repeated_refusals_pause_push(self):
        self.make_user("paz")
        a, _, ha = self.session("paz")
        a.put("/api/auth/mfa/push", headers=ha, json={"enabled": True})
        b, _, _ = self.session("paz")
        for _ in range(3):
            b.post("/api/auth/mfa/push/start", headers=H)
            cid = a.get("/api/auth/push/pending").json()["requests"][0]["id"]
            a.post(f"/api/auth/push/{cid}/answer", headers=ha, json={"number": None})
        self.assertEqual(b.post("/api/auth/mfa/push/start", headers=H).status_code, 429)

    def test_push_with_nobody_signed_in_says_so(self):
        self.make_user("pol")
        a, _, ha = self.session("pol")
        a.put("/api/auth/mfa/push", headers=ha, json={"enabled": True})
        a.post("/api/auth/logout", headers=ha)
        b, body, _ = self.session("pol")
        self.assertEqual(b.post("/api/auth/mfa/push/start", headers=H).status_code, 409)

    # ------------------------------------------------------------ policy
    def test_policy_changes_need_the_password_and_must_be_satisfiable(self):
        r = self.client.put("/api/admin/mfa/policy", headers=self.h, json={"password": "wrong", "remember_days": 3})
        self.assertEqual(r.status_code, 403)
        bad = self.client.put("/api/admin/mfa/policy", headers=self.h, json={"password": PW, "min_strength": {"admin": "phishing_resistant"}, "allowed": {"passkey": False}})
        self.assertEqual(bad.status_code, 422, "a requirement nobody can meet would lock everyone out")
        ok = self.client.put("/api/admin/mfa/policy", headers=self.h, json={"password": PW, "remember_days": 7})
        self.assertEqual(ok.status_code, 200, ok.text)
        self.assertEqual(ok.json()["policy"]["remember_days"], 7)

    def test_raising_a_role_requirement_sends_people_to_enrol(self):
        self.make_user("vic")
        c, _, h = self.session("vic")
        self.assertEqual(c.get("/api/overview").status_code, 200)
        self.assertEqual(self.client.put("/api/admin/mfa/policy", headers=self.h, json={"password": PW, "min_strength": {"viewer": "weak"}}).status_code, 200)
        r = c.get("/api/overview")
        self.assertEqual((r.status_code, r.json()["detail"]), (403, "mfa_setup_required"))
        self.assertEqual(c.get("/api/auth/me").json()["mfa_required"], "weak")
        conn = db.connect()
        mfa.save_policy(conn, {"min_strength": {"viewer": "none"}})
        conn.close()

    # ------------------------------------------------------------ trusted devices and risk
    def test_a_remembered_device_skips_the_second_step_only_while_the_sign_in_looks_normal(self):
        self.make_user("tess")
        self.add_email("tess", "tess@example.test")
        self.assertEqual(self.client.put("/api/admin/mfa/policy", headers=self.h, json={"password": PW, "remember_days": 5}).status_code, 200)
        c, body, _ = self.session("tess")
        c.post("/api/auth/mfa/email/send", headers=H)
        r = c.post("/api/auth/mfa", headers=H, json={"code": self.code_from_mail(), "method": "email", "remember": True})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertIn("aegis_td", c.cookies)
        again = c.post("/api/auth/login", json={"username": "tess", "password": PW}).json()
        self.assertFalse(again["mfa_required"], "known device, normal sign-in")
        other = TestClient(app)
        other.cookies.set("aegis_td", c.cookies.get("aegis_td"))
        r = other.post("/api/auth/login", json={"username": "tess", "password": PW}).json()
        self.assertTrue(r["mfa_required"], "the trust cookie alone, from a device never seen, is not enough")
        self.assertTrue(any("device" in x.lower() for x in r["risk"]["reasons"]))

    def test_risk_reasons_and_history_are_visible_to_the_user(self):
        self.make_user("rhea")
        c, _, h = self.session("rhea")
        self.session("rhea")  # a second, different device
        rows = c.get("/api/auth/mfa/methods").json()["history"]
        self.assertGreaterEqual(len(rows), 2)
        self.assertTrue(any(r["risk"] >= 20 for r in rows))

    def test_failed_passwords_raise_the_risk_of_the_next_sign_in(self):
        self.make_user("flo")
        self.session("flo")
        for _ in range(3):
            TestClient(app).post("/api/auth/login", json={"username": "flo", "password": "wrong-password-1A!"})
        conn = db.connect()
        user = db.one(conn, "SELECT * FROM users WHERE username='flo'")
        risk = mfa.assess(conn, user, "testclient", "x", None, mfa.policy(conn))
        conn.close()
        self.assertTrue(any("failed password" in r for r in risk["reasons"]))

    # ------------------------------------------------------------ recovery and assurance
    def test_recovery_is_approved_by_a_different_administrator_and_works_once(self):
        self.make_user("rex", "viewer")
        self.add_email("rex", "rex@example.test")
        c, _, _ = self.session("rex")
        self.assertEqual(c.post("/api/auth/mfa/recovery/request", headers=H, json={"reason": "lost my phone"}).json()["status"], "pending")
        listing = self.client.get("/api/admin/mfa/users").json()["recovery"]
        rid = next(r["id"] for r in listing if r["user"] == "rex" and r["status"] == "pending")
        SENT.clear()
        ap = self.client.post(f"/api/admin/mfa/recovery/{rid}/approve", headers=self.h, json={"password": PW})
        self.assertEqual(ap.status_code, 200, ap.text)
        code = ap.json()["code"]
        self.assertTrue(ap.json()["emailed"] and code in SENT[-1]["text"])
        self.assertEqual(c.post("/api/auth/mfa", headers=H, json={"code": "aaaaa-bbbbb", "method": "recovery"}).status_code, 401)
        r = c.post("/api/auth/mfa", headers=H, json={"code": code, "method": "recovery"})
        self.assertEqual((r.status_code, r.json().get("recovery_login")), (200, True))
        c2, _, _ = self.session("rex")
        self.assertEqual(c2.post("/api/auth/mfa", headers=H, json={"code": code, "method": "recovery"}).status_code, 401, "one use only")

    def test_nobody_approves_their_own_recovery(self):
        conn = db.connect()
        boss = db.one(conn, "SELECT * FROM users WHERE username='boss'")
        rid = mfa.request_recovery(conn, boss, "testclient", "me")["id"]
        conn.close()
        r = self.client.post(f"/api/admin/mfa/recovery/{rid}/approve", headers=self.h, json={"password": PW})
        self.assertEqual(r.status_code, 403)

    def test_assurance_table_and_reset(self):
        self.make_user("ula")
        self.add_email("ula", "ula@example.test")
        users = {u["username"]: u for u in self.client.get("/api/admin/mfa/users").json()["users"]}
        self.assertEqual(users["ula"]["methods"], ["email"])
        self.assertEqual(users["ula"]["strength"], "weak")
        self.assertTrue(users["boss"]["meets"])
        uid = users["ula"]["id"]
        self.assertEqual(self.client.post(f"/api/admin/mfa/users/{uid}/reset", headers=self.h, json={"password": "nope"}).status_code, 403)
        self.assertEqual(self.client.post(f"/api/admin/mfa/users/{uid}/reset", headers=self.h, json={"password": PW}).status_code, 200)
        users = {u["username"]: u for u in self.client.get("/api/admin/mfa/users").json()["users"]}
        self.assertEqual(users["ula"]["methods"], [])
        boss = users["boss"]["id"]
        self.assertEqual(self.client.post(f"/api/admin/mfa/users/{boss}/reset", headers=self.h, json={"password": PW}).status_code, 409)


class Templates(unittest.TestCase):
    CTX = {"user": "<script>alert(1)</script>", "code": "123456", "ip": "203.0.113.5", "device": "Edge on Windows", "reasons": ["A device this account has not used before"], "url": "http://x/settings", "ts": 0,
           "who": "<b>mallory</b>", "reason": "lost phone", "what": "An authenticator app was added", "minutes": 10, "title": "Brute-force login attempts <img src=x>", "text": "11 failed logins from 1.2.3.4",
           "severity": 4, "rows": [("&#127919;", "Tactic", "Credential Access")], "action": "Block the source IP.", "simulated": True,
           "data": {"org": "Test College", "generated": "now", "posture": 61, "maturity": "Defined", "residual": 40, "critical": 2, "high": 5, "met": 7, "total": 12, "assessed": 30, "controls": 60, "incidents": 1, "alerts": 4, "tasks": 3, "requests": 0}}
    KINDS = ("login_code", "verify_email", "new_signin", "password_changed", "account_locked", "mfa_changed", "recovery_code", "recovery_requested", "alert", "test", "report")

    def test_every_message_has_text_and_html_and_escapes_what_it_shows(self):
        for kind in self.KINDS:
            subject, text, html = mailtpl.render(kind, {**self.CTX, "code": "abcde-12345" if kind == "recovery_code" else "123456"})
            self.assertTrue(subject and text and html.startswith("<!doctype html>"), kind)
            self.assertNotIn("<script>", html, kind)
            self.assertNotIn("<img src=x>", html, kind)
            self.assertNotIn("<b>mallory</b>", html, kind)
            self.assertIn("prefers-color-scheme", html, kind)
            self.assertIn("max-width:620px", html, kind)
            self.assertIn('role="presentation"', html, kind)
            self.assertLess(len(html), 40_000, "far below the size at which Gmail clips a message")
            self.assertNotIn("http://", html.replace("http://x/settings", "").replace("http://www.w3.org", "").replace("urn:", ""), "nothing is loaded from elsewhere")

    def test_client_compatibility_features_are_present(self):
        _, _, html = mailtpl.render("login_code", self.CTX)
        for needle in ("<!--[if mso]>", "v:roundrect", "format-detection", "color-scheme", "data-ogsc", 'lang="en"', "mso-hide:all"):
            self.assertIn(needle, html)
        _, _, a = mailtpl.render("alert", self.CTX)
        self.assertIn("Critical", a, "severity is written in words, not only colour")
        self.assertIn("Simulated", a)

    def test_the_code_is_one_selectable_value_and_in_the_subject(self):
        subject, text, html = mailtpl.render("login_code", self.CTX)
        self.assertEqual(subject, "123456 is your Aegis sign-in code")
        self.assertIn(">123456<", html, "one element, so copying gives six digits")
        self.assertIn("123456", text)


class SendPaths(Base):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls._orig = notify.send_mail
        notify.send_mail = fake_send

    @classmethod
    def tearDownClass(cls):
        notify.send_mail = cls._orig
        super().tearDownClass()

    def setUp(self):
        SENT.clear()

    def test_an_alert_is_sent_as_a_designed_message_with_the_rules_own_advice(self):
        cfg = {**notify.DEFAULTS, "smtp_host": "x", "smtp_to": "a@example.test, b@example.test"}
        notify._deliver(cfg, "Brute-force login attempts", "11 failed logins", 3, {"rows": [("&#127919;", "Tactic", "Credential Access")], "action": "Block the source IP.", "simulated": True})
        self.assertEqual(SENT[-1]["to"], ["a@example.test", "b@example.test"])
        self.assertIn("Recommended action", SENT[-1]["html"])
        self.assertIn("Block the source IP.", SENT[-1]["text"])

    def test_the_gallery_lists_previews_and_mails_a_sample(self):
        self.enrol_mfa()
        listing = self.client.get("/api/settings/notify/templates").json()["templates"]
        self.assertEqual({t["id"] for t in listing}, set(mailtpl.CATALOGUE))
        for t in listing:
            r = self.client.get(f"/api/settings/notify/templates/{t['id']}")
            self.assertEqual(r.status_code, 200, t["id"])
            self.assertTrue(r.json()["html"].startswith("<!doctype html>"))
        self.assertEqual(self.client.get("/api/settings/notify/templates/nope").status_code, 404)
        conn = db.connect()
        notify.save(conn, {"smtp_host": "smtp.test.invalid", "smtp_to": "me@example.test", "smtp_from": "aegis@test.invalid"})
        conn.close()
        SENT.clear()
        r = self.client.post("/api/settings/notify/templates/alert/send", headers=self.h)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(SENT[-1]["subject"].startswith("[Sample] "))

    def test_the_preview_document_has_its_own_policy_and_the_scheme_toggle_works(self):
        self.enrol_mfa()
        dark = self.client.get("/api/settings/notify/templates/login_code/render?scheme=dark")
        light = self.client.get("/api/settings/notify/templates/login_code/render?scheme=light")
        self.assertEqual(dark.status_code, 200)
        self.assertIn("@media all{", dark.text.replace("@media all {", "@media all{"))
        self.assertNotIn("prefers-color-scheme:dark", dark.text)
        self.assertIn("@media not all", light.text)
        policy = dark.headers["content-security-policy"]
        self.assertIn("default-src 'none'", policy)
        self.assertIn("style-src 'unsafe-inline'", policy)
        self.assertNotIn("script-src", policy.replace("default-src 'none'", ""))
        self.assertEqual(dark.headers["x-frame-options"], "SAMEORIGIN")
        self.assertEqual(self.client.get("/api/settings/notify/templates/nope/render").status_code, 404)
        self.assertEqual(self.client.get("/api/settings/notify/templates/alert/render?scheme=purple").status_code, 422)

    def test_the_test_button_sends_the_test_message(self):
        notify._deliver({**notify.DEFAULTS, "smtp_host": "x", "smtp_to": "a@example.test"}, "Test notification from Aegis", "x", 3, {"kind": "test"})
        self.assertEqual(SENT[-1]["subject"], "[Aegis] Test message")

    def test_the_scheduled_report_has_a_summary_in_the_message(self):
        from app import scheduler
        conn = db.connect()
        d = scheduler.body_data(conn)
        conn.close()
        subject, text, html = mailtpl.render("report", {"data": d, "subject": "[Aegis] weekly"})
        self.assertIn(d["org"], html)
        self.assertEqual(subject, "[Aegis] weekly")
        self.assertIn("Security posture", scheduler.body_text(db.connect()))


if __name__ == "__main__":
    unittest.main()


class LinksAndAddresses(Base):
    def setUp(self):
        self.enrol_mfa()

    def test_a_forged_host_header_never_decides_where_an_e_mail_link_points(self):
        from app import config

        class Req:
            def __init__(self, host, scheme="http", fwd=""):
                self.headers = {"host": host, **({"x-forwarded-proto": fwd} if fwd else {})}
                self.url = type("U", (), {"scheme": scheme})()

        old = config.PUBLIC_URL
        try:
            config.PUBLIC_URL = ""
            self.assertEqual(config.base_url(Req("evil.example")), "", "an unknown host gets no link at all")
            self.assertEqual(config.base_url(Req("localhost:8000")), "http://localhost:8000")
            self.assertEqual(config.base_url(Req("localhost:8000", fwd="https")), "https://localhost:8000")
            config.PUBLIC_URL = "https://aegis.example.edu"
            self.assertEqual(config.base_url(Req("evil.example")), "https://aegis.example.edu", "the configured address always wins")
        finally:
            config.PUBLIC_URL = old

    def test_an_address_that_could_bend_a_mailto_link_is_refused(self):
        self.client.post("/api/users", headers=self.h, json={"username": "addr1", "password": PW, "role": "viewer"})
        c = TestClient(app)
        r = c.post("/api/auth/login", json={"username": "addr1", "password": PW})
        h = {**H, "x-csrf-token": r.json()["user"]["csrf"]}
        for bad in ("a@b.co?bcc=x@y.zz", "a b@c.dd", "a@b.co&x=1", "<a>@b.co", "a@@b.co"):
            self.assertEqual(c.post("/api/auth/email", headers=h, json={"email": bad, "password": PW}).status_code, 422, repr(bad))

    def test_changing_the_password_forgets_remembered_devices(self):
        self.client.post("/api/users", headers=self.h, json={"username": "pwd1", "password": PW, "role": "viewer"})
        conn = db.connect()
        uid = db.one(conn, "SELECT id FROM users WHERE username='pwd1'")["id"]
        mfa.trust_device(conn, {"id": uid}, "1.2.3.4", "ua", 7)
        conn.close()
        c = TestClient(app)
        r = c.post("/api/auth/login", json={"username": "pwd1", "password": PW})
        h = {**H, "x-csrf-token": r.json()["user"]["csrf"]}
        self.assertEqual(c.post("/api/auth/password", headers=h, json={"current": PW, "new": PW + "z9"}).status_code, 200)
        conn = db.connect()
        n = conn.execute("SELECT COUNT(*) FROM trusted_devices WHERE user_id=?", (uid,)).fetchone()[0]
        conn.close()
        self.assertEqual(n, 0)
