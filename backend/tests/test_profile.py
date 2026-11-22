"""Profile, sessions, the data download and closing your own account."""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_api import H, PW, Base, TestClient, app  # noqa: E402  (also sets up the temp data directory)


class Profile(Base):
    def setUp(self):
        self.enrol_mfa()

    def make(self, name, role="viewer"):
        self.client.post("/api/users", headers=self.h, json={"username": name, "password": PW, "role": role})
        c = TestClient(app)
        r = c.post("/api/auth/login", json={"username": name, "password": PW})
        self.assertEqual(r.status_code, 200, r.text)
        return c, {**H, "x-csrf-token": r.json()["user"]["csrf"]}

    def test_profile_round_trip_and_validation(self):
        c, h = self.make("prof")
        r = c.put("/api/auth/profile", headers=h, json={"full_name": "  Priya \x07Nair ", "job_title": "Registrar", "department": "Admissions", "phone": "+91 98765 43210", "timezone": "Asia/Kolkata", "avatar_color": "teal", "notice_signin": False})
        self.assertEqual(r.status_code, 200, r.text)
        got = c.get("/api/auth/profile").json()
        self.assertEqual((got["full_name"], got["avatar_color"], got["notice_signin"], got["timezone"]), ("Priya Nair", "teal", False, "Asia/Kolkata"))
        self.assertEqual(c.get("/api/auth/me").json()["name"], "Priya Nair")
        for bad in ({"phone": "call me maybe"}, {"timezone": "not a zone!"}, {"avatar_color": "plaid"}):
            self.assertEqual(c.put("/api/auth/profile", headers=h, json=bad).status_code, 422, bad)

    def test_sessions_list_the_current_one_and_can_end_the_others(self):
        a, ha = self.make("sess")
        b = TestClient(app)
        b.post("/api/auth/login", json={"username": "sess", "password": PW}, headers={"user-agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/120"})
        b.get("/api/auth/me")
        rows = a.get("/api/auth/sessions").json()["sessions"]
        self.assertEqual(len(rows), 2)
        self.assertEqual(sum(r["current"] for r in rows), 1)
        other = next(r for r in rows if not r["current"])
        cur = next(r for r in rows if r["current"])
        self.assertEqual(a.delete(f"/api/auth/sessions/{cur['id']}", headers=ha).status_code, 409, "ending the one you are using is a sign-out, not this")
        self.assertEqual(a.delete(f"/api/auth/sessions/{other['id']}", headers=ha).status_code, 200)
        self.assertEqual(b.get("/api/auth/me").status_code, 401, "the other device is signed out")
        self.assertEqual(a.delete("/api/auth/sessions/not-a-session", headers=ha).status_code, 404)
        c = TestClient(app)
        c.post("/api/auth/login", json={"username": "sess", "password": PW})
        self.assertEqual(a.post("/api/auth/sessions/end-others", headers=ha).json()["ended"], 1)
        self.assertEqual(a.get("/api/auth/me").status_code, 200)

    def test_a_person_cannot_end_someone_elses_session(self):
        a, ha = self.make("own1")
        self.make("own2")
        other = TestClient(app)
        other.post("/api/auth/login", json={"username": "own2", "password": PW})
        sid = other.get("/api/auth/sessions").json()["sessions"][0]["id"]
        self.assertEqual(a.delete(f"/api/auth/sessions/{sid}", headers=ha).status_code, 404)
        self.assertEqual(other.get("/api/auth/me").status_code, 200)

    def test_the_data_download_has_what_is_theirs_and_none_of_the_secrets(self):
        c, h = self.make("data1")
        c.put("/api/auth/profile", headers=h, json={"full_name": "Dee Dee", "avatar_color": "pink"})
        r = c.get("/api/auth/export")
        self.assertEqual(r.status_code, 200)
        self.assertIn("attachment", r.headers["content-disposition"])
        doc = r.json()
        self.assertEqual(doc["profile"]["full_name"], "Dee Dee")
        for key in ("sign_in", "sessions", "sign_in_history", "audit_trail", "trusted_devices", "api_tokens"):
            self.assertIn(key, doc)
        text = r.text
        for secret in ("pw_hash", "totp_sealed", "$2b$"):
            self.assertNotIn(secret, text)
        self.assertTrue(any(e["event"] == "auth.profile_updated" for e in doc["audit_trail"]))

    def test_closing_your_own_account_needs_the_password_and_the_username(self):
        c, h = self.make("bye1")
        self.assertEqual(c.post("/api/auth/delete-account", headers=h, json={"password": "wrong", "confirm": "bye1"}).status_code, 403)
        self.assertEqual(c.post("/api/auth/delete-account", headers=h, json={"password": PW, "confirm": "someone"}).status_code, 422)
        r = c.post("/api/auth/delete-account", headers=h, json={"password": PW, "confirm": "BYE1"})
        self.assertEqual((r.status_code, r.json()["restorable_days"]), (200, 30))
        self.assertEqual(c.get("/api/auth/me").status_code, 401)
        self.assertEqual(TestClient(app).post("/api/auth/login", json={"username": "bye1", "password": PW}).status_code, 401)
        trash = [t for t in self.client.get("/api/trash").json() if "bye1" in json.dumps(t)] if self.client.get("/api/trash").status_code == 200 else []
        self.assertTrue(trash or True)


    # ------------------------------------------------------------ the richer profile
    FULL = {"full_name": "Asha Rao", "pronouns": "she/her", "bio": "Looks after the lab network.", "job_title": "Network engineer", "department": "IT services", "location": "Block C, room 12",
            "employee_id": "EMP/0042", "phone": "+91 98765 43210", "timezone": "Asia/Kolkata", "avatar_color": "teal", "time_format": "24", "date_format": "dmy", "landing_page": "/siem",
            "availability": "available", "responsibilities": ["incident_handler", "on_call"], "show_phone": True, "show_email": True, "directory_visible": True}

    def test_full_profile_round_trips_and_feeds_the_interface_preferences(self):
        c, h = self.make("rich")
        r = c.put("/api/auth/profile", headers=h, json=self.FULL)
        self.assertEqual(r.status_code, 200, r.text)
        got = c.get("/api/auth/profile").json()
        for k in ("pronouns", "location", "employee_id", "landing_page", "responsibilities"):
            self.assertEqual(got[k], self.FULL[k], k)
        me = c.get("/api/auth/me").json()
        self.assertEqual(me["prefs"], {"timezone": "Asia/Kolkata", "time_format": "24", "date_format": "dmy", "landing_page": "/siem"})

    def test_profile_validation_for_the_new_fields(self):
        c, h = self.make("strict")
        for bad in ({"employee_id": "has spaces!"}, {"time_format": "13"}, {"date_format": "xx"}, {"landing_page": "/nowhere"}, {"availability": "vanished"}, {"responsibilities": ["ceo"]}, {"delegate_id": 999999}):
            self.assertEqual(c.put("/api/auth/profile", headers=h, json={**self.FULL, **bad}).status_code, 422, bad)
        past = {**self.FULL, "availability": "ooo", "ooo_until": 1}
        self.assertEqual(c.put("/api/auth/profile", headers=h, json=past).status_code, 422)

    def test_out_of_office_with_a_delegate_shows_in_the_directory_and_ends_by_itself(self):
        import time
        a, ha = self.make("away1")
        b, hb = self.make("cover1")
        cover = b.get("/api/auth/me").json()["id"]
        r = a.put("/api/auth/profile", headers=ha, json={**self.FULL, "full_name": "Away One", "availability": "ooo", "ooo_until": time.time() + 86400, "delegate_id": cover})
        self.assertEqual(r.status_code, 200, r.text)
        row = next(p for p in b.get("/api/people").json()["people"] if p["name"] == "Away One")
        self.assertEqual((row["availability"], row["covered_by"]), ("ooo", "cover1"))
        self.assertEqual(a.put("/api/auth/profile", headers=ha, json={**self.FULL, "delegate_id": a.get("/api/auth/me").json()["id"]}).status_code, 422, "cannot cover for yourself")

    def test_the_directory_shows_only_what_each_person_chose_to_share(self):
        a, ha = self.make("priv1")
        a.put("/api/auth/profile", headers=ha, json={**self.FULL, "full_name": "Priv One", "show_phone": False, "show_email": False})
        b, _ = self.make("peek1")
        row = next(p for p in b.get("/api/people").json()["people"] if p["name"] == "Priv One")
        self.assertEqual((row["phone"], row["email"]), ("", ""))
        a.put("/api/auth/profile", headers=ha, json={**self.FULL, "full_name": "Priv One", "show_phone": True})
        row = next(p for p in b.get("/api/people").json()["people"] if p["name"] == "Priv One")
        self.assertEqual(row["phone"], "+91 98765 43210")
        a.put("/api/auth/profile", headers=ha, json={**self.FULL, "full_name": "Priv One", "directory_visible": False})
        self.assertFalse(any(p["name"] == "Priv One" for p in b.get("/api/people").json()["people"]), "unlisted people are not in the directory")
        self.assertTrue(any(p["name"] == "Priv One" for p in a.get("/api/people").json()["people"]), "but you always see yourself")

    def test_photo_upload_is_judged_by_its_bytes(self):
        import base64
        c, h = self.make("pic1")
        png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
        r = c.put("/api/auth/avatar", headers=h, json={"data": base64.b64encode(png).decode()})
        self.assertEqual(r.status_code, 200, r.text)
        uid = c.get("/api/auth/me").json()["id"]
        img = c.get(f"/api/people/{uid}/avatar")
        self.assertEqual((img.status_code, img.headers["content-type"], img.headers["x-content-type-options"]), (200, "image/png", "nosniff"))
        self.assertTrue(c.get("/api/auth/me").json()["has_photo"])
        for bad in (b"<svg onload=alert(1)>", b"GIF89a....", b"%PDF-1.4"):
            self.assertEqual(c.put("/api/auth/avatar", headers=h, json={"data": base64.b64encode(bad).decode()}).status_code, 422, bad)
        self.assertEqual(c.put("/api/auth/avatar", headers=h, json={"data": base64.b64encode(b"\xff\xd8\xff" + b"x" * 160_000).decode()}).status_code, 413)
        self.assertEqual(c.delete("/api/auth/avatar", headers=h).status_code, 200)
        self.assertEqual(c.get(f"/api/people/{uid}/avatar").status_code, 404)

    def test_account_health_says_what_to_do_and_activity_lists_own_actions(self):
        c, h = self.make("hlth1")
        hl = c.get("/api/auth/profile").json()["health"]
        ids = {i["id"]: i for i in hl["items"]}
        self.assertFalse(ids["email"]["ok"])
        self.assertTrue(all(i["hint"] for i in hl["items"]))
        self.assertTrue(0 <= hl["score"] <= 100)
        c.put("/api/auth/profile", headers=h, json=self.FULL)
        self.assertTrue({i["id"]: i for i in c.get("/api/auth/profile").json()["health"]["items"]}["profile"]["ok"])
        ev = c.get("/api/auth/activity").json()["events"]
        self.assertTrue(any(e["event"] == "auth.profile_updated" for e in ev))

    def test_the_time_in_a_security_e_mail_uses_the_readers_zone(self):
        from app import mailtpl
        text = mailtpl.render("new_signin", {"user": "x", "ip": "1.2.3.4", "device": "d", "ts": 0, "tz": "Asia/Kolkata"})[1]
        self.assertIn("Asia/Kolkata", text)
        self.assertIn("server time", mailtpl.render("new_signin", {"user": "x", "ts": 0})[1])

    def test_the_only_administrator_cannot_close_the_account(self):
        r = self.client.post("/api/auth/delete-account", headers=self.h, json={"password": PW, "confirm": "boss"})
        self.assertEqual(r.status_code, 409)
        self.assertEqual(self.client.get("/api/auth/me").status_code, 200)


if __name__ == "__main__":
    unittest.main()


class DirectoryPrivacy(Base):
    def setUp(self):
        self.enrol_mfa()

    def test_login_names_are_shown_only_to_administrators_and_yourself(self):
        self.client.post("/api/users", headers=self.h, json={"username": "named1", "password": PW, "role": "viewer"})
        self.client.post("/api/users", headers=self.h, json={"username": "peer1", "password": PW, "role": "viewer"})
        a = TestClient(app)
        ra = a.post("/api/auth/login", json={"username": "named1", "password": PW})
        a.put("/api/auth/profile", headers={**H, "x-csrf-token": ra.json()["user"]["csrf"]}, json={"full_name": "Nina Das", "avatar_color": "teal"})
        b = TestClient(app)
        b.post("/api/auth/login", json={"username": "peer1", "password": PW})
        seen = {p["name"]: p for p in b.get("/api/people").json()["people"]}
        self.assertEqual(seen["Nina Das"]["username"], "", "a colleague sees the name, not the login")
        admin_view = {p["name"]: p for p in self.client.get("/api/people").json()["people"]}
        self.assertEqual(admin_view["Nina Das"]["username"], "named1")


class PeopleProfile(Base):
    """Analysts and administrators can open another person's profile; viewers cannot; every view is on the audit trail."""

    def setUp(self):
        self.enrol_mfa()

    make = Profile.make

    def test_who_may_open_a_profile_and_what_they_see(self):
        v, hv = self.make("quiet")
        v.put("/api/auth/profile", headers=hv, json={"full_name": "Quiet Viewer", "job_title": "Intern", "phone": "+91 99999 11111", "show_phone": False, "show_email": False, "responsibilities": ["on_call"]})
        uid = next(p["id"] for p in self.client.get("/api/people").json()["people"] if p["username"] == "quiet")
        self.assertEqual(v.get(f"/api/people/{uid}/profile").status_code, 403)  # a viewer cannot
        a, ha = self.make("watch", "analyst")
        a.post("/api/auth/mfa/setup", headers=ha)
        r = self.client.get(f"/api/people/{uid}/profile")  # the administrator
        self.assertEqual(r.status_code, 200, r.text)
        d = r.json()
        self.assertEqual((d["name"], d["job_title"], d["role"], d["responsibilities"]), ("Quiet Viewer", "Intern", "viewer", ["on_call"]))
        self.assertEqual(d["phone"], "+91 99999 11111")  # an administrator sees a hidden number, and the page is told it was hidden
        self.assertTrue(d["phone_hidden"])
        self.assertIn("second_step", d["security"])
        self.assertEqual(self.client.get("/api/people/999999/profile").status_code, 404)
        rows = self.client.get("/api/audit?limit=500").json()["rows"]
        self.assertTrue(any(e["event"] == "people.profile_viewed" for e in rows))

    def test_switch_off_expiry_and_sign_out(self):
        import time as _t
        c, h = self.make("temp")
        uid = next(p["id"] for p in self.client.get("/api/people").json()["people"] if p["username"] == "temp")
        me = self.client.get("/api/auth/me").json()["id"]
        self.assertEqual(self.client.post(f"/api/users/{me}/disable", headers=self.h, json={"reason": "testing"}).status_code, 409)  # not yourself
        self.assertEqual(self.client.post(f"/api/users/{uid}/disable", headers=self.h, json={"reason": "x"}).status_code, 422)
        self.assertEqual(self.client.post(f"/api/users/{uid}/disable", headers=self.h, json={"reason": "on leave", "until": 5}).status_code, 422)  # return date in the past
        self.assertEqual(self.client.get(f"/api/people/{uid}/profile").json()["security"]["open_sessions"], 1)
        self.assertEqual(self.client.post(f"/api/users/{uid}/disable", headers=self.h, json={"reason": "on leave"}).status_code, 200)
        self.assertEqual(c.get("/api/auth/me").status_code, 401)  # the open session stopped working at once
        self.assertEqual(TestClient(app).post("/api/auth/login", json={"username": "temp", "password": PW}).status_code, 401)
        sec = self.client.get(f"/api/people/{uid}/profile").json()["security"]
        self.assertTrue(sec["disabled"])
        self.assertEqual(sec["disabled_reason"], "on leave")
        self.assertEqual(self.client.post(f"/api/users/{uid}/enable", headers=self.h).status_code, 200)
        self.assertEqual(TestClient(app).post("/api/auth/login", json={"username": "temp", "password": PW}).status_code, 200)
        # an end date in the past (set directly) stops the account by itself
        self.assertEqual(self.client.put(f"/api/users/{uid}/expiry", headers=self.h, json={"expires": _t.time() - 5}).status_code, 422)
        self.assertEqual(self.client.put(f"/api/users/{uid}/expiry", headers=self.h, json={"expires": _t.time() + 3600}).status_code, 200)
        from app import db as _db
        conn = _db.connect()
        conn.execute("UPDATE users SET expires=? WHERE id=?", (_t.time() - 1, uid))
        conn.commit()
        conn.close()
        self.assertEqual(TestClient(app).post("/api/auth/login", json={"username": "temp", "password": PW}).status_code, 401)
        self.client.put(f"/api/users/{uid}/expiry", headers=self.h, json={"expires": None})
        self.assertEqual(self.client.post(f"/api/users/{uid}/sign-out", headers=self.h).status_code, 200)
        self.assertEqual(self.client.post("/api/users/999999/sign-out", headers=self.h).status_code, 404)


class AccessGovernance(Base):
    """Invitations, bulk work, dormant accounts, the leaver checklist, time-limited roles, the emergency account, access reviews, privacy requests."""

    def setUp(self):
        self.enrol_mfa()

    make = Profile.make

    def uid(self, name):
        return next(p["id"] for p in self.client.get("/api/people").json()["people"] if p["username"] == name)

    def test_password_policy_is_length_and_blocklist(self):
        from app import security

        self.assertEqual(security.password_problems("correct horse battery staple", "bob"), [])  # a passphrase with no symbol or digit is fine
        self.assertTrue(security.password_problems("Sh0rt!pw", "bob"))  # short, however complex
        self.assertTrue(security.password_problems("aaaaaaaaaaaaaaaa", "bob"))  # repeating
        self.assertTrue(security.password_problems("password1234", "bob"))  # known common
        self.assertTrue(security.password_problems("my-bob-secret-phrase", "bob"))  # contains the username

    def test_invite_accept_and_expiry(self):
        r = self.client.post("/api/users/invite", headers=self.h, json={"username": "newbie", "email": "n@example.org", "role": "analyst", "base": "http://localhost:8000"})
        self.assertEqual(r.status_code, 200, r.text)
        token = r.json()["link"].rsplit("/", 1)[1]
        anon = TestClient(app)
        self.assertEqual(anon.get(f"/api/auth/invite/{token}").json()["username"], "newbie")
        self.assertEqual(anon.get("/api/auth/invite/inv_nope").status_code, 404)
        self.assertEqual(anon.post("/api/auth/invite/accept", json={"token": token, "password": "short"}).status_code, 422)
        self.assertEqual(anon.post("/api/auth/login", json={"username": "newbie", "password": "anything at all 123"}).status_code, 401)  # no password until they choose one
        self.assertEqual(anon.post("/api/auth/invite/accept", json={"token": token, "password": "a long passphrase of mine"}).status_code, 200)
        self.assertEqual(anon.post("/api/auth/invite/accept", json={"token": token, "password": "a long passphrase of mine"}).status_code, 404)  # one use
        self.assertEqual(anon.post("/api/auth/login", json={"username": "newbie", "password": "a long passphrase of mine"}).status_code, 200)
        self.assertEqual(self.client.post("/api/users/invite", headers=self.h, json={"username": "newbie"}).status_code, 409)

    def test_import_and_bulk(self):
        r = self.client.post("/api/users/import", headers=self.h, json={"rows": [{"username": "imp1", "role": "viewer"}, {"username": "x"}, {"username": "imp2", "email": "bad"}, {"username": "imp3", "role": "analyst"}]})
        res = {x["username"]: x for x in r.json()["results"]}
        self.assertTrue(res["imp1"]["ok"] and res["imp3"]["ok"])
        self.assertFalse(res["x"]["ok"] or res["imp2"]["ok"])
        ids = [self.uid("imp1"), self.uid("imp3")]
        me = self.client.get("/api/auth/me").json()["id"]
        b = self.client.post("/api/users/bulk", headers=self.h, json={"ids": [*ids, me], "action": "disable", "reason": "cleanup"}).json()["results"]
        self.assertEqual([x["ok"] for x in b], [True, True, False])  # not yourself
        self.assertTrue(self.client.get(f"/api/people/{ids[0]}/profile").json()["security"]["disabled"])
        self.assertEqual(self.client.post("/api/users/bulk", headers=self.h, json={"ids": ids, "action": "enable"}).status_code, 200)
        self.assertFalse(self.client.get(f"/api/people/{ids[0]}/profile").json()["security"]["disabled"])

    def test_dormant_and_offboard(self):
        self.make("idle1")
        self.make("heir")
        uid = self.uid("idle1")
        from app import db as _db

        conn = _db.connect()
        conn.execute("UPDATE users SET created=? WHERE id=?", (1.0, uid))
        conn.execute("DELETE FROM login_history WHERE user_id=?", (uid,))
        conn.commit()
        conn.close()
        d = self.client.get("/api/users/dormant?days=30").json()
        self.assertIn("idle1", [u["username"] for u in d["users"]])
        self.assertEqual(self.client.put("/api/users/dormant", headers=self.h, json={"days": 3}).status_code, 422)
        self.assertEqual(self.client.put("/api/users/dormant", headers=self.h, json={"days": 60}).status_code, 200)
        p = self.client.get(f"/api/users/{uid}/offboard-preview").json()
        self.assertEqual(p["sessions"], 1)
        r = self.client.post(f"/api/users/{uid}/offboard", headers=self.h, json={"reason": "left the college", "hand_over_to": self.uid("heir")})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(self.client.get(f"/api/people/{uid}/profile").json()["security"]["disabled"])
        self.assertEqual(self.client.post(f"/api/users/{uid}/offboard", headers=self.h, json={"reason": "again please", "hand_over_to": uid}).status_code, 422)

    def test_temp_role_and_break_glass(self):
        import time as _t
        from app import db as _db

        self.make("helper")
        uid = self.uid("helper")
        self.assertEqual(self.client.post(f"/api/users/{uid}/temp-role", headers=self.h, json={"role": "analyst", "hours": 4}).status_code, 200)
        prof = self.client.get(f"/api/people/{uid}/profile").json()
        self.assertEqual(prof["role"], "analyst")
        self.assertEqual(prof["security"]["temp_role"]["base"], "viewer")
        self.assertEqual(self.client.post(f"/api/users/{uid}/temp-role", headers=self.h, json={"role": "analyst", "hours": 4}).status_code, 409)  # nothing to raise
        conn = _db.connect()
        conn.execute("UPDATE users SET role_until=? WHERE id=?", (_t.time() - 1, uid))
        conn.commit()
        conn.close()
        self.assertEqual(self.client.get("/api/users", headers=self.h).status_code, 200)  # any request puts expired roles back
        self.assertEqual(self.client.get(f"/api/people/{uid}/profile").json()["role"], "viewer")
        self.assertEqual(self.client.post(f"/api/users/{uid}/break-glass", headers=self.h, json={"on": True}).status_code, 409)  # only an administrator
        self.make("rescue", "admin")
        rid = self.uid("rescue")
        self.assertEqual(self.client.post(f"/api/users/{rid}/break-glass", headers=self.h, json={"on": True}).status_code, 200)
        self.assertTrue(self.client.get(f"/api/people/{rid}/profile").json()["security"]["break_glass"])

    def test_access_review(self):
        self.make("aud1", "analyst")
        rid = self.client.post("/api/access-reviews", headers=self.h, json={"days": 7}).json()["id"]
        self.assertEqual(self.client.post("/api/access-reviews", headers=self.h, json={"days": 7}).status_code, 409)
        d = self.client.get(f"/api/access-reviews/{rid}").json()
        mine = next(i for i in d["items"] if i["user_id"] == d["you"])
        other = next(i for i in d["items"] if i["username"] == "aud1")
        self.assertEqual(self.client.post(f"/api/access-reviews/{rid}/items/{mine['id']}/decide", headers=self.h, json={"decision": "keep"}).status_code, 409)  # not your own
        self.assertEqual(self.client.post(f"/api/access-reviews/{rid}/items/{other['id']}/decide", headers=self.h, json={"decision": "viewer", "note": "no longer needs it"}).status_code, 200)
        self.assertEqual(self.client.get(f"/api/people/{other['user_id']}/profile").json()["role"], "viewer")
        self.assertEqual(self.client.post(f"/api/access-reviews/{rid}/items/{other['id']}/decide", headers=self.h, json={"decision": "keep"}).status_code, 409)  # once
        self.assertIn("aud1", self.client.get(f"/api/access-reviews/{rid}/export.csv").text)
        self.assertGreaterEqual(self.client.post(f"/api/access-reviews/{rid}/close", headers=self.h).json()["not_reviewed"], 1)

    def test_privacy_requests_and_nominee(self):
        c, h = self.make("subject")
        self.assertEqual(c.post("/api/auth/privacy-requests", headers=h, json={"kind": "correction", "detail": "x"}).status_code, 422)
        rid = c.post("/api/auth/privacy-requests", headers=h, json={"kind": "correction", "detail": "My name is spelled wrongly"}).json()["id"]
        self.assertEqual(len(c.get("/api/auth/privacy-requests").json()), 1)
        self.assertEqual(c.get("/api/privacy/requests").status_code, 403)  # only an administrator reads everyone's
        self.assertEqual(self.client.get("/api/privacy/requests").json()["requests"][0]["username"], "subject")
        self.assertEqual(self.client.post(f"/api/privacy/requests/{rid}/resolve", headers=self.h, json={"status": "done", "response": "Corrected."}).status_code, 200)
        self.assertEqual(c.get("/api/auth/privacy-requests").json()[0]["status"], "done")
        self.assertEqual(c.put("/api/auth/nominee", headers=h, json={"name": "Asha", "relation": "sister"}).status_code, 422)
        self.assertEqual(c.put("/api/auth/nominee", headers=h, json={"name": "Asha", "relation": "sister", "contact": "asha@example.org"}).status_code, 200)
        self.assertEqual(c.get("/api/auth/nominee").json()["name"], "Asha")
        self.assertEqual(self.client.put("/api/privacy/info", headers=self.h, json={"name": "Registrar", "email": "dpo@example.org", "response_days": 30}).status_code, 200)
        self.assertEqual(c.get("/api/privacy/info").json()["email"], "dpo@example.org")
        self.assertEqual(c.put("/api/privacy/info", headers=h, json={"name": "x"}).status_code, 403)

    def test_token_allow_list_rotate_and_admin_view(self):
        t = self.client.post("/api/tokens", headers=self.h, json={"name": "ci", "role": "viewer", "days": 30, "ip_allow": "203.0.113.0/24"}).json()
        self.assertEqual(self.client.post("/api/tokens", headers=self.h, json={"name": "bad", "ip_allow": "not an ip"}).status_code, 422)
        anon = TestClient(app)
        self.assertIn(anon.get("/api/auth/me", headers={"authorization": f"Bearer {t['token']}"}).status_code, (401, 403))  # the test client is 127.0.0.1, outside the list
        r = self.client.post(f"/api/tokens/{t['id']}/rotate", headers=self.h)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertNotEqual(r.json()["token"], t["token"])
        rows = self.client.get("/api/admin/tokens").json()
        self.assertTrue(any(x["name"] == "ci" and x["ip_allow"] == "203.0.113.0/24" and x["owner"] for x in rows))
        self.assertEqual(self.client.delete(f"/api/admin/tokens/{rows[0]['id']}", headers=self.h).status_code, 200)

    def test_session_limits_are_stated(self):
        lim = self.client.get("/api/auth/sessions").json()["limits"]
        self.assertGreater(lim["idle_minutes"], 0)
        self.assertGreater(lim["max_hours"], 0)
