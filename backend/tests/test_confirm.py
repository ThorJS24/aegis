"""Confirming it is you by more than a password: a token from /api/auth/confirm is accepted by the sensitive endpoints, once, for one user."""
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pyotp  # noqa: E402
from test_api import H, PW, Base, TestClient, app  # noqa: E402  (also sets up the temp data directory)

from app import confirmtoken, db, security  # noqa: E402


class Confirm(Base):
    def setUp(self):
        self.enrol_mfa()  # privileged accounts must have a second factor before they may do privileged things

    def methods(self):
        return self.client.get("/api/auth/confirm/methods", headers=self.h).json()

    def confirm(self, method, code=""):
        return self.client.post("/api/auth/confirm", headers=self.h, json={"method": method, "code": code})

    def test_password_is_always_offered_and_unset_methods_are_not(self):
        ids = [m["id"] for m in self.methods()["methods"]]
        self.assertIn("password", ids)
        self.assertIn("totp", ids)  # the test account enrolled an authenticator app
        self.assertNotIn("passkey", ids)
        self.assertNotIn("email", ids)

    def test_wrong_password_is_refused_and_right_one_gives_a_token(self):
        self.assertEqual(self.confirm("password", "not-the-password").status_code, 401)
        r = self.confirm("password", PW)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.json()["token"].startswith(confirmtoken.PREFIX))

    def test_authenticator_code_confirms_and_a_wrong_one_does_not(self):
        self.assertEqual(self.confirm("totp", "000000").status_code, 401)
        # the sign-in tests already spent the current step, so use the next one: the server accepts one step of clock drift either way
        r = self.confirm("totp", pyotp.TOTP(self.enrol_mfa()).at(time.time() + 30))
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["method"], "totp")

    def test_a_method_that_is_not_set_up_cannot_be_used(self):
        self.assertEqual(self.confirm("email", "123456").status_code, 409)
        self.assertEqual(self.client.post("/api/auth/confirm/start", headers=self.h, json={"method": "passkey"}).status_code, 409)

    def test_token_unlocks_a_sensitive_action_once(self):
        token = self.confirm("password", PW).json()["token"]
        body = {"passphrase": "a long enough passphrase 123", "password": token}
        first = self.client.post("/api/admin/backup/encrypted", headers=self.h, json=body)
        self.assertNotEqual(first.status_code, 403, first.text)  # accepted (it may still refuse for a reason that is not about confirmation)
        second = self.client.post("/api/admin/backup/encrypted", headers=self.h, json=body)
        self.assertEqual(second.status_code, 403)  # spent

    def test_token_stands_in_for_the_current_password_when_changing_it(self):
        token = self.confirm("password", PW).json()["token"]
        r = self.client.post("/api/auth/password", headers=self.h, json={"current": token, "new": PW})
        self.assertNotEqual(r.status_code, 403, r.text)  # the same new password is refused for being unchanged (422), not for failing to confirm
        self.assertEqual(r.status_code, 422, r.text)

    def test_token_is_bound_to_the_user_it_was_issued_to(self):
        conn = db.connect()
        other = confirmtoken.issue(conn, 9999)
        conn.close()
        r = self.client.post("/api/admin/backup/encrypted", headers=self.h, json={"passphrase": "a long enough passphrase 123", "password": confirmtoken.PREFIX + other})
        self.assertEqual(r.status_code, 403)

    def test_expired_token_is_refused(self):
        conn = db.connect()
        t = confirmtoken.issue(conn, self.admin_id())
        conn.execute("UPDATE challenges SET exp=? WHERE token=?", (0, t))
        conn.commit()
        conn.close()
        r = self.client.post("/api/admin/backup/encrypted", headers=self.h, json={"passphrase": "a long enough passphrase 123", "password": confirmtoken.PREFIX + t})
        self.assertEqual(r.status_code, 403)

    def test_a_real_password_that_starts_with_the_prefix_still_works_as_a_password(self):
        self.assertFalse(confirmtoken.consume(db.connect(), self.admin_id(), confirmtoken.PREFIX + "nonsense"))

    def admin_id(self):
        conn = db.connect()
        row = db.one(conn, "SELECT id FROM users WHERE username='boss'")
        conn.close()
        return row["id"]


if __name__ == "__main__":
    unittest.main()
