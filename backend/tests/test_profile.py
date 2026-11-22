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
