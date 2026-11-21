"""Phone-number sign-in: the code flow, the same protections as the e-mail codes, sealed provider secrets, and each delivery route with the network mocked."""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_api import H, PW, Base, TestClient, app  # noqa: E402  (also sets up the temp data directory)

from app import db, mfa, sms  # noqa: E402


class Phone(Base):
    def setUp(self):
        self.enrol_mfa()
        conn = db.connect()
        sms.save(conn, {"provider": "demo"})
        mfa.save_policy(conn, {"min_strength": {"admin": "strong", "analyst": "strong", "viewer": "none"}, "allowed": {"totp": True, "email": True, "sms": True, "push": True, "passkey": True}})
        conn.execute("DELETE FROM mfa_challenges")
        conn.execute("DELETE FROM sms_demo")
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

    def last_code(self):
        conn = db.connect()
        row = conn.execute("SELECT body FROM sms_demo ORDER BY id DESC LIMIT 1").fetchone()
        conn.close()
        self.assertIsNotNone(row, "no message was delivered")
        import re
        return re.search(r"\b(\d{6})\b", row["body"]).group(1)

    def add_phone(self, name, number="+91 98765 43210"):
        c, _, h = self.session(name)
        r = c.post("/api/auth/phone", headers=h, json={"phone": number, "password": PW})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(c.post("/api/auth/phone/verify", headers=h, json={"code": self.last_code()}).status_code, 200)
        self.assertEqual(c.put("/api/auth/mfa/sms", headers=h, json={"enabled": True}).status_code, 200)
        return c, h

    # ------------------------------------------------------------ the flow
    def test_phone_code_sign_in(self):
        self.make_user("priya")
        self.add_phone("priya")
        c, body, _ = self.session("priya")
        self.assertTrue(body["mfa_required"])
        self.assertEqual(body["methods"], ["sms"])
        self.assertTrue(body["phone_to"].startswith("+91") and body["phone_to"].endswith("210") and "98765" not in body["phone_to"], "the number is masked")
        self.assertEqual(c.post("/api/auth/mfa/sms/send", headers=H).status_code, 200)
        code = self.last_code()
        self.assertEqual(c.post("/api/auth/mfa", headers=H, json={"code": "000000", "method": "sms"}).status_code, 401)
        r = c.post("/api/auth/mfa", headers=H, json={"code": code, "method": "sms"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["user"]["username"], "priya")
        self.assertEqual(c.post("/api/auth/mfa", headers=H, json={"code": code, "method": "sms"}).status_code, 401, "a code works once")

    def test_the_number_must_be_complete_the_password_checked_and_confirmed_before_use(self):
        self.make_user("pavan")
        c, _, h = self.session("pavan")
        self.assertEqual(c.post("/api/auth/phone", headers=h, json={"phone": "12345", "password": PW}).status_code, 422, "too short")
        self.assertEqual(c.post("/api/auth/phone", headers=h, json={"phone": "+91 98765 43210", "password": "wrong"}).status_code, 403)
        self.assertEqual(c.put("/api/auth/mfa/sms", headers=h, json={"enabled": True}).status_code, 409, "cannot turn on an unconfirmed number")
        self.assertEqual(c.post("/api/auth/phone", headers=h, json={"phone": "+91 98765 43210", "password": PW}).status_code, 200)
        self.assertEqual(c.post("/api/auth/phone/verify", headers=h, json={"code": "123456"}).status_code, 422, "a wrong code does not confirm it")

    # ------------------------------------------------------------ reading a number the way people type it
    def test_every_common_way_of_typing_the_same_number_means_the_same_number(self):
        same = ["+91 98765 43210", "(+91) 98765-43210", "0091 98765 43210", "098765 43210", "98765 43210", "91 98765 43210", "+91-98765-43210", "91-(98765)-43210", "  +91 9876543210  ", "+91.98765.43210"]
        for t in same:
            self.assertEqual(sms.normalize(t, "IN"), "+919876543210", t)
        self.assertEqual(sms.normalize("+91 98765 43210"), "+919876543210", "a plus needs no assumed country")
        self.assertEqual(sms.normalize("+1 (415) 555-2671", "IN"), "+14155552671", "its own country code beats the assumed one")
        self.assertEqual(sms.normalize("07911 123456", "GB"), "+447911123456", "a national leading 0 is dropped for that country")
        self.assertEqual(sms.normalize("٩٨٧٦٥ ٤٣٢١٠", "IN"), "+919876543210", "digits in other scripts")

    def test_numbers_that_cannot_receive_a_text_are_refused_with_a_reason(self):
        for text, why in (("12345", "length"), ("011 2345 6789", "landline"), ("abc", "letters"), ("1-800-FLOWERS", "letters"), ("+91 98765 43210 x123", "extension"), ("", "empty"), ("+999 123 4567", "country")):
            with self.assertRaises(ValueError, msg=why):
                sms.normalize(text, "IN")
        d = sms.describe("98765 43210", None)
        self.assertFalse(d["valid"], "with no country to assume and no plus, say so")
        self.assertIn("country", d["error"].lower())

    def test_the_form_can_ask_what_a_typed_number_means(self):
        self.make_user("pari")
        c, _, h = self.session("pari")
        r = c.post("/api/auth/phone/check", headers=h, json={"phone": "(098765) 43210"})
        self.assertEqual(r.status_code, 200)
        d = r.json()
        self.assertTrue(d["valid"] and d["e164"] == "+919876543210" and d["country"] == "India" and d["international"] == "+91 98765 43210" and d["type"] == "mobile", d)
        self.assertEqual(c.post("/api/auth/phone/check", headers=h, json={"phone": "07911 123456", "region": "GB"}).json()["e164"], "+447911123456")
        self.assertEqual(c.post("/api/auth/phone/check", headers=h, json={"phone": "98765 43210", "region": "ZZ"}).status_code, 422, "an unknown country is refused")
        regions = c.get("/api/auth/phone/regions", headers=h).json()
        self.assertEqual(regions["default"], "IN")
        self.assertTrue(any(x["region"] == "IN" and x["code"] == 91 for x in regions["regions"]))

    def test_the_default_country_is_the_administrators_choice(self):
        self.assertEqual(self.client.put("/api/auth/mfa/sms/config", headers=self.h, json={"default_region": "GB"}).status_code, 200)
        self.make_user("polly")
        c, _, h = self.session("polly")
        self.assertEqual(c.post("/api/auth/phone/check", headers=h, json={"phone": "07911 123456"}).json()["e164"], "+447911123456")
        self.assertEqual(self.client.put("/api/auth/mfa/sms/config", headers=self.h, json={"default_region": "XX"}).status_code, 422)
        self.assertEqual(self.client.put("/api/auth/mfa/sms/config", headers=self.h, json={"default_region": "IN"}).status_code, 200)

    def test_resend_is_throttled_and_the_code_is_not_stored_in_clear(self):
        self.make_user("pooja")
        self.add_phone("pooja")
        c, _, _ = self.session("pooja")
        self.assertEqual(c.post("/api/auth/mfa/sms/send", headers=H).status_code, 200)
        self.assertEqual(c.post("/api/auth/mfa/sms/send", headers=H).status_code, 429)
        conn = db.connect()
        row = conn.execute("SELECT secret FROM mfa_challenges WHERE kind='sms' ORDER BY created DESC LIMIT 1").fetchone()
        conn.close()
        self.assertNotIn(self.last_code(), row["secret"])

    def test_wrong_codes_use_the_challenge_up_after_five_tries(self):
        self.make_user("pranav")
        self.add_phone("pranav")
        c, _, _ = self.session("pranav")
        c.post("/api/auth/mfa/sms/send", headers=H)
        code = self.last_code()
        for _ in range(5):
            c.post("/api/auth/mfa", headers=H, json={"code": "111111", "method": "sms"})
        self.assertNotEqual(c.post("/api/auth/mfa", headers=H, json={"code": code, "method": "sms"}).status_code, 200)

    def test_policy_can_turn_phone_codes_off(self):
        self.make_user("padma")
        self.add_phone("padma")
        conn = db.connect()
        mfa.save_policy(conn, {"allowed": {"sms": False, "totp": True}})
        conn.close()
        c, body, _ = self.session("padma")
        self.assertNotIn("sms", body.get("methods", []), "a method the policy has turned off is not offered")
        self.assertFalse(body.get("mfa_required"), "with nothing else enrolled, no second step is asked for")
        self.assertEqual(c.put("/api/auth/mfa/sms", headers={**H, "x-csrf-token": body["user"]["csrf"]}, json={"enabled": True}).status_code, 409, "and it cannot be turned on again")

    def test_an_administrator_reset_removes_the_phone_too(self):
        self.make_user("paro")
        self.add_phone("paro")
        conn = db.connect()
        target = db.one(conn, "SELECT * FROM users WHERE username='paro'")
        admin = db.one(conn, "SELECT * FROM users WHERE role='admin' LIMIT 1")
        mfa.reset_user(conn, target, admin)
        row = db.one(conn, "SELECT mfa_phone, phone_verified, sms_mfa FROM users WHERE username='paro'")
        conn.close()
        self.assertEqual((row["mfa_phone"], row["phone_verified"], row["sms_mfa"]), ("", 0, 0))

    # ------------------------------------------------------------ administrator settings
    def test_provider_secrets_are_sealed_and_never_returned(self):
        r = self.client.put("/api/auth/mfa/sms/config", headers=self.h, json={"provider": "twilio", "twilio_sid": "ACtest123", "twilio_token": "super-secret-token", "twilio_from": "+15005550006"})
        self.assertEqual(r.status_code, 200, r.text)
        shown = r.json()["config"]
        self.assertTrue(shown["twilio_token_set"] and shown["ready"])
        self.assertNotIn("super-secret-token", json.dumps(self.client.get("/api/auth/mfa/sms/config", headers=self.h).json()))
        conn = db.connect()
        stored = conn.execute("SELECT value FROM settings WHERE key='sms_config'").fetchone()["value"]
        conn.close()
        self.assertNotIn("super-secret-token", stored, "the token is sealed in the database")
        r = self.client.put("/api/auth/mfa/sms/config", headers=self.h, json={"twilio_from": "+15005550007"})  # an empty secret field keeps the stored one
        self.assertTrue(r.json()["config"]["twilio_token_set"])

    def test_settings_are_validated_and_for_administrators_only(self):
        self.assertEqual(self.client.put("/api/auth/mfa/sms/config", headers=self.h, json={"provider": "carrier-pigeon"}).status_code, 422)
        self.assertEqual(self.client.put("/api/auth/mfa/sms/config", headers=self.h, json={"provider": "http", "http_url": "http://sms.example.test/send"}).status_code, 422, "https only")
        self.assertEqual(self.client.put("/api/auth/mfa/sms/config", headers=self.h, json={"provider": "http", "http_url": "https://127.0.0.1/send"}).status_code, 422, "no private addresses")
        self.make_user("pia2")
        c, _, h = self.session("pia2")
        self.assertEqual(c.get("/api/auth/mfa/sms/config", headers=h).status_code, 403)
        self.assertEqual(c.put("/api/auth/mfa/sms/config", headers=h, json={"provider": "demo"}).status_code, 403)

    def test_the_demo_inbox_shows_a_test_message_to_an_administrator(self):
        r = self.client.post("/api/auth/mfa/sms/test", headers=self.h, json={"phone": "+91 98765 43210"})
        self.assertEqual(r.status_code, 200, r.text)
        inbox = self.client.get("/api/auth/mfa/sms/config", headers=self.h).json()["demo_inbox"]
        self.assertTrue(inbox and "test message" in inbox[0]["body"].lower())

    # ------------------------------------------------------------ the delivery routes, with the network replaced
    def with_network(self, handler):
        seen = []
        orig = sms._call

        def fake(req):
            seen.append(req)
            return handler(req)
        sms._call = fake
        self.addCleanup(setattr, sms, "_call", orig)
        return seen

    def test_twilio_sends_basic_auth_and_the_right_fields(self):
        seen = self.with_network(lambda req: (201, json.dumps({"sid": "SM1"})))
        conn = db.connect()
        sms.save(conn, {"provider": "twilio", "twilio_sid": "ACtest123", "twilio_token": "tok", "twilio_from": "+15005550006"})
        self.assertEqual(sms.send(conn, "+919876543210", "hello"), "twilio")
        conn.close()
        req = seen[0]
        self.assertIn("/Accounts/ACtest123/Messages.json", req.full_url)
        self.assertTrue(req.get_header("Authorization").startswith("Basic "))
        self.assertIn(b"To=%2B919876543210", req.data)

    def test_twilio_errors_are_reported_without_secrets(self):
        self.with_network(lambda req: (400, json.dumps({"message": "The number is unverified. Trial accounts cannot send to unverified numbers."})))
        conn = db.connect()
        sms.save(conn, {"provider": "twilio", "twilio_sid": "ACtest123", "twilio_token": "tok", "twilio_from": "+15005550006"})
        with self.assertRaises(sms.SmsError) as cm:
            sms.send(conn, "+919876543210", "hello")
        conn.close()
        self.assertIn("unverified", cm.exception.message)
        self.assertNotIn("tok", cm.exception.message.replace("trial", "").replace("Trial", ""))

    def test_telegram_links_a_number_when_the_person_shares_their_own_contact(self):
        def handler(req):
            if "getUpdates" in req.full_url:
                return 200, json.dumps({"ok": True, "result": [
                    {"update_id": 5, "message": {"from": {"id": 77}, "chat": {"id": 77}, "contact": {"user_id": 77, "phone_number": "919876543210"}}},
                    {"update_id": 6, "message": {"from": {"id": 99}, "chat": {"id": 99}, "contact": {"user_id": 12345, "phone_number": "919000000000"}}},  # someone else's contact: ignored
                ]})
            return 200, json.dumps({"ok": True})
        seen = self.with_network(handler)
        conn = db.connect()
        sms.save(conn, {"provider": "telegram", "telegram_token": "123:abc"})
        self.assertEqual(sms.send(conn, "+919876543210", "your code"), "telegram")
        self.assertTrue(any("sendMessage" in r.full_url for r in seen))
        with self.assertRaises(sms.SmsError) as cm:  # a number nobody shared is not guessed at
            sms.send(conn, "+919000000000", "your code")
        conn.close()
        self.assertEqual(cm.exception.status, 409)

    def test_callmebot_and_a_generic_provider(self):
        seen = self.with_network(lambda req: (200, "Message queued"))
        conn = db.connect()
        sms.save(conn, {"provider": "callmebot", "callmebot_key": "k123"})
        self.assertEqual(sms.send(conn, "+919876543210", "code 123456"), "callmebot")
        self.assertIn("phone=%2B919876543210", seen[0].full_url)
        self.assertIn("apikey=k123", seen[0].full_url)
        self.with_network(lambda req: (200, json.dumps({"success": False, "error": "Out of quota"})))
        sms.save(conn, {"provider": "http", "http_url": "https://textbelt.com/text", "http_key": "textbelt", "http_body": "phone={to}&message={text}&key={key}"})
        with self.assertRaises(sms.SmsError) as cm:
            sms.send(conn, "+919876543210", "hi")
        conn.close()
        self.assertIn("Out of quota", cm.exception.message)

    def test_callmebot_errors_hidden_behind_a_success_status_are_still_errors(self):
        self.with_network(lambda req: (200, '<p>Message to: +91<p style="color:red"><b>APIKey is invalid.</b> Please create a new one'))
        conn = db.connect()
        sms.save(conn, {"provider": "callmebot", "callmebot_key": "k123"})
        with self.assertRaises(sms.SmsError) as cm:
            sms.send(conn, "+919876543210", "hi")
        conn.close()
        self.assertIn("invalid", cm.exception.message.lower())

    def test_a_generic_provider_can_use_local_numbers_json_bodies_and_headers(self):
        seen = self.with_network(lambda req: (200, json.dumps({"type": "success"})))
        conn = db.connect()
        # Fast2SMS style: a GET with the ten-digit local number in the address
        sms.save(conn, {"provider": "http", "http_method": "GET", "http_url": "https://www.fast2sms.com/dev/bulkV2?authorization={key}&route=q&message={text}&numbers={local}", "http_key": "KEY1", "http_headers": ""})
        sms.send(conn, "+919876543210", "code 123456")
        self.assertIn("numbers=9876543210", seen[0].full_url)
        self.assertIn("authorization=KEY1", seen[0].full_url)
        self.assertIn("message=code%20123456", seen[0].full_url)
        # MSG91 style: a JSON body whose own braces survive, and a header carrying the key
        sms.save(conn, {"provider": "http", "http_method": "POST", "http_url": "https://control.msg91.com/api/v5/flow/", "http_key": "AUTH9",
                        "http_body": '{"template_id": "T1", "recipients": [{"mobiles": "{to}", "otp": "{text}"}]}', "http_headers": "authkey: {key}" + chr(10) + "Accept: application/json"})
        sms.send(conn, "+919876543210", 'it "works"')
        req = seen[-1]
        self.assertEqual(req.get_header("Content-type"), "application/json")
        self.assertEqual(req.get_header("Authkey"), "AUTH9")
        sent = json.loads(req.data)
        self.assertEqual(sent["recipients"][0]["mobiles"], "919876543210")
        self.assertEqual(sent["recipients"][0]["otp"], 'it "works"', "quotes in the message cannot break out of the JSON")
        conn.close()

    def test_malformed_provider_headers_are_refused_when_saved(self):
        for bad in ("no colon here", "Bad Name: x", chr(10).join(f"X-{n}: {n}" for n in range(6))):
            r = self.client.put("/api/auth/mfa/sms/config", headers=self.h, json={"provider": "http", "http_url": "https://sms.example.test/send", "http_headers": bad})
            self.assertEqual(r.status_code, 422, bad)

    def test_a_failed_delivery_does_not_leave_a_usable_code(self):
        self.with_network(lambda req: (500, "boom"))
        conn = db.connect()
        sms.save(conn, {"provider": "twilio", "twilio_sid": "ACtest123", "twilio_token": "tok", "twilio_from": "+15005550006"})
        conn.close()
        self.make_user("pallavi")
        c, _, h = self.session("pallavi")
        r = c.post("/api/auth/phone", headers=h, json={"phone": "+91 98765 43210", "password": PW})
        self.assertGreaterEqual(r.status_code, 400)
        conn = db.connect()
        pending = conn.execute("SELECT COUNT(*) AS n FROM mfa_challenges WHERE kind='verify_phone' AND status='pending'").fetchone()["n"]
        conn.close()
        self.assertEqual(pending, 0)


if __name__ == "__main__":
    unittest.main()


class Format(unittest.TestCase):
    def test_code_message_leads_with_the_code_and_is_plain_ascii(self):
        from app import smsfmt
        m = smsfmt.code("123456", 600, "1.2.3.4")
        self.assertTrue(m.plain.startswith("123456 is your Aegis sign-in code."))
        self.assertIn("10 minutes", m.plain)
        self.assertTrue(m.plain.isascii())

    def test_telegram_layout_has_a_copyable_code_and_escapes_values(self):
        from app import smsfmt
        m = smsfmt.alert("Odd <b>", "a & b", "<1.2.3.4>")
        self.assertNotIn("<1.2.3.4>", m.html)
        self.assertIn("&lt;1.2.3.4&gt;", m.html)
        self.assertIn("<code>654321</code>", smsfmt.code("654321", 300).html)

    def test_origin_line_is_last_when_the_public_address_is_known(self):
        from app import config, smsfmt
        old = config.PUBLIC_URL
        config.PUBLIC_URL = "https://aegis.example.org"
        try:
            self.assertTrue(smsfmt.code("111222", 600).plain.endswith("@aegis.example.org #111222"))
        finally:
            config.PUBLIC_URL = old


class TelegramBot(Phone):
    """The Telegram bot: one-time link, approvals with number matching, sessions, settings, and code expiry. The Bot API is mocked."""

    def setUp(self):
        super().setUp()
        self.sent = []

        def handler(req):
            self.sent.append((req.full_url.rsplit("/", 1)[-1], dict(__import__("urllib.parse", fromlist=["x"]).parse_qsl((req.data or b"").decode()))))
            return 200, json.dumps({"ok": True, "result": [] if "getUpdates" in req.full_url else {"username": "aegis_test_bot"}})
        self.with_network(handler)
        import urllib.request as ur
        from app import tgbot
        self._orig = (ur.urlopen,)
        self.tgbot = tgbot
        conn = db.connect()
        sms.save(conn, {"provider": "telegram", "telegram_token": "123:abc"})
        conn.execute("DELETE FROM tg_links")
        conn.execute("DELETE FROM tg_link_tokens")
        conn.commit()
        conn.close()

    def link(self, name):
        c, _, h = self.session(name)
        r = c.post("/api/auth/telegram/link", headers=h, json={"password": PW})
        self.assertEqual(r.status_code, 200, r.text)
        secret = r.json()["url"].split("start=")[1]
        self.assertRegex(r.json()["code"], r"^[A-Z2-9]{4}-[A-Z2-9]{4}$")
        conn = db.connect()
        chat = 5000 + sum(map(ord, name))
        self.tgbot.handle(conn, "123:abc", {"update_id": 1, "message": {"chat": {"id": chat, "type": "private"}, "from": {"id": chat, "username": name}, "text": f"/start {secret}"}})
        conn.close()
        return c, h, chat, secret

    def test_a_one_time_link_ties_the_chat_to_the_account_and_works_once(self):
        self.make_user("kiran")
        c, h, chat, secret = self.link("kiran")
        st = c.get("/api/auth/telegram/status", headers=h).json()
        self.assertTrue(st["linked"])
        conn = db.connect()
        self.tgbot.handle(conn, "123:abc", {"update_id": 2, "message": {"chat": {"id": 777, "type": "private"}, "from": {"id": 777}, "text": f"/start {secret}"}})
        self.assertIsNone(conn.execute("SELECT 1 FROM tg_links WHERE chat_id='777'").fetchone(), "a used link cannot be used again")
        conn.close()
        r = c.post("/api/auth/telegram/link", headers=h, json={"password": "wrong"})
        self.assertEqual(r.status_code, 403, "asking for a link needs the password")

    def test_the_code_can_be_typed_in_any_style_and_guessing_is_limited(self):
        self.make_user("tara")
        c, _, h = self.session("tara")
        code = c.post("/api/auth/telegram/link", headers=h, json={"password": PW}).json()["code"]
        conn = db.connect()
        say = lambda n, chat, t: self.tgbot.handle(conn, "123:abc", {"update_id": n, "message": {"chat": {"id": chat, "type": "private"}, "from": {"id": chat}, "text": t}})  # noqa: E731
        for i in range(5):
            say(i, 9001, "ZZZZ-ZZZZ")
        say(6, 9001, code)  # right code, but this chat has used up its guesses
        self.assertIsNone(conn.execute("SELECT 1 FROM tg_links WHERE chat_id='9001'").fetchone())
        say(7, 9002, " " + code.lower().replace("-", " ") + " ")  # lower case, spaces: still fine
        self.assertIsNotNone(conn.execute("SELECT 1 FROM tg_links WHERE chat_id='9002'").fetchone())
        conn.close()
        self.sent.clear()
        conn = db.connect()
        say(8, 9003, "hello")
        self.assertTrue(any(m == "sendMessage" and "not connected" in p.get("text", "") for m, p in self.sent), "any message gets an answer")
        conn.close()

    def test_codes_go_to_the_linked_chat_without_a_phone_number(self):
        self.make_user("meera")
        c, h, chat, _ = self.link("meera")
        self.assertEqual(c.put("/api/auth/mfa/sms", headers=h, json={"enabled": True}).status_code, 200)
        c2, body, _ = self.session("meera")
        self.assertIn("sms", body["methods"])
        self.sent.clear()
        self.assertEqual(c2.post("/api/auth/mfa/sms/send", headers=H).status_code, 200)
        msg = [p for m, p in self.sent if m == "sendMessage" and p.get("chat_id") == str(chat)]
        self.assertTrue(msg and "<code>" in msg[-1]["text"] and msg[-1].get("parse_mode") == "HTML")

    def test_approving_from_telegram_needs_the_right_number(self):
        self.make_user("nila")
        c, h, chat, _ = self.link("nila")
        self.assertEqual(c.put("/api/auth/mfa/push", headers=h, json={"enabled": True}).status_code, 200)
        c2, body, _ = self.session("nila")
        self.assertEqual(c2.post("/api/auth/mfa/push/start", headers=H).status_code, 200)
        conn = db.connect()
        row = conn.execute("SELECT id, number FROM mfa_challenges WHERE kind='push' AND status='pending' ORDER BY created DESC LIMIT 1").fetchone()
        cb = lambda n, d: {"update_id": n, "callback_query": {"id": str(n), "data": d, "message": {"message_id": 1, "chat": {"id": chat}}}}  # noqa: E731
        wrong = (row["number"] % 80) + 10
        wrong = wrong if wrong != row["number"] else wrong + 1
        self.tgbot.handle(conn, "123:abc", cb(10, f"ap:{row['id']}:{wrong}"))
        self.assertEqual(conn.execute("SELECT status FROM mfa_challenges WHERE id=?", (row["id"],)).fetchone()["status"], "denied", "a wrong number refuses the sign-in")
        conn.close()

    def test_sessions_and_settings_from_telegram_and_a_stranger_chat_does_nothing(self):
        self.make_user("omar")
        c, h, chat, _ = self.link("omar")
        self.session("omar")
        conn = db.connect()
        cb = lambda n, d, ch=chat: {"update_id": n, "callback_query": {"id": str(n), "data": d, "message": {"message_id": 1, "chat": {"id": ch}}}}  # noqa: E731
        uid = conn.execute("SELECT id FROM users WHERE username='omar'").fetchone()["id"]
        before = conn.execute("SELECT COUNT(*) FROM sessions WHERE user_id=?", (uid,)).fetchone()[0]
        self.tgbot.handle(conn, "123:abc", cb(20, "so", 424242))  # a chat that is not linked
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM sessions WHERE user_id=?", (uid,)).fetchone()[0], before)
        self.tgbot.handle(conn, "123:abc", cb(21, "st:al"))
        self.assertEqual(conn.execute("SELECT tg_alerts FROM users WHERE id=?", (uid,)).fetchone()[0], 0)
        self.tgbot.handle(conn, "123:abc", cb(22, "so"))
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM sessions WHERE user_id=?", (uid,)).fetchone()[0], 0)
        conn.close()

    def test_sign_in_and_session_messages_carry_the_details(self):
        self.make_user("uma")
        c, h, chat, _ = self.link("uma")
        conn = db.connect()
        u = db.one(conn, "SELECT * FROM users WHERE username='uma'")
        ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
        risk = {"score": 50, "reasons": ["A device this account has not used before", "A network this account has not signed in from before"]}
        text = self.tgbot._facts_html(self.tgbot.login_facts(conn, u, "8.8.8.8", ua, risk, "totp"))
        for needle in ("Chrome 126 on Windows 10 or 11", "8.8.8.8", "The public internet", "Password and authenticator app", "High (50/100)", "not seen on this account before", "first time on this account", "uma"):
            self.assertIn(needle, text)
        conn.execute("INSERT INTO sessions (sid_hash, user_id, csrf, created, last_seen, pending_mfa, ip, ua) VALUES ('0123456789abcdefxx', ?, 'x', ?, ?, 0, '8.8.8.8', ?)", (u["id"], 1.0, 2.0, ua))
        conn.commit()
        t, kb = self.tgbot.view_sessions(conn, u)
        self.assertIn("Chrome 126", t)
        self.assertTrue(any(b["callback_data"] == "sd:0123456789abcdef" for r in kb for b in r), "each session has a details button")
        t2, _ = self.tgbot.view_session(conn, u, "0123456789abcdef")
        self.assertIn("Last active", t2)
        self.assertIn("#01234567", t2)
        conn.close()

    def test_user_agent_and_address_kinds(self):
        from app import uainfo
        self.assertEqual(uainfo.parse("Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1")["full"], "Safari 17 on iOS 17 (phone)")
        self.assertEqual(uainfo.parse("curl/8.5.0")["kind"], "tool or script")
        self.assertIn("localhost", uainfo.ip_kind("127.0.0.1"))
        self.assertIn("public", uainfo.ip_kind("8.8.8.8"))

    def test_the_background_bot_can_run_one_round(self):
        """The poll loop swallows its own errors, so a wrong import would fail silently: run one round and check it registered the commands."""
        import threading
        calls = []
        orig = self.tgbot.api
        done = threading.Event()

        def fake(token, method, **p):
            calls.append(method)
            if method == "getUpdates":
                done.set()
                raise SystemExit  # stop the loop after one round
            return {"ok": True, "result": []}
        self.tgbot.api = fake
        self.addCleanup(setattr, self.tgbot, "api", orig)
        t = threading.Thread(target=self.tgbot._run, daemon=True)
        t.start()
        self.assertTrue(done.wait(5), f"the loop never reached getUpdates: {calls}")
        self.assertIn("setMyCommands", calls)

    def test_a_phone_code_stops_working_after_five_minutes(self):
        self.make_user("rhea")
        conn = db.connect()
        sms.save(conn, {"provider": "demo"})
        conn.close()
        c, _, h = self.session("rhea")
        self.assertEqual(c.post("/api/auth/phone", headers=h, json={"phone": "+91 98765 43210", "password": PW}).status_code, 200)
        exp = c.get("/api/auth/mfa/methods", headers=h).json()["phone_code_expires"]
        import time
        self.assertTrue(0 < exp - time.time() <= 300)
        conn = db.connect()
        conn.execute("UPDATE mfa_challenges SET expires=? WHERE kind='verify_phone'", (time.time() - 1,))
        conn.commit()
        conn.close()
        r = c.post("/api/auth/phone/verify", headers=h, json={"code": self.last_code()})
        self.assertEqual(r.status_code, 422)
        self.assertIn("five minutes", r.json()["detail"])


for _n in dir(Phone):  # TelegramBot borrows Phone's helpers; it must not rerun Phone's own tests
    if _n.startswith("test_") and _n not in TelegramBot.__dict__:
        setattr(TelegramBot, _n, None)
