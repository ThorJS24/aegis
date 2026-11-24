"""What a person sees when a request goes wrong: a plain message for bad input, a reference for a crash, and headers kept on refusals."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_api import Base, TestClient, app  # noqa: E402  (also sets up the temp data directory)

from fastapi import HTTPException  # noqa: E402


class Errors(Base):
    def test_bad_input_names_the_field_in_plain_words(self):
        r = self.client.post("/api/auth/password", headers=self.h, json={})
        self.assertEqual(r.status_code, 422)
        d = r.json()["detail"]
        self.assertIsInstance(d, str)
        self.assertIn("is required", d)
        self.assertNotIn("loc", d)

    def test_unknown_api_path_is_a_json_404(self):
        r = self.client.get("/api/does-not-exist")
        self.assertEqual(r.status_code, 404)
        self.assertEqual(r.json()["detail"], "Not found.")

    def test_a_crash_gives_a_reference_and_no_internals(self):
        def boom():
            raise RuntimeError("secret detail /etc/passwd")
        app.add_api_route("/api/_test_boom", boom)
        app.router.routes.insert(0, app.router.routes.pop())  # ahead of the catch-all page route
        try:
            r = TestClient(app, raise_server_exceptions=False).get("/api/_test_boom")
        finally:
            app.router.routes.pop(0)
        self.assertEqual(r.status_code, 500)
        self.assertIn("reference", r.json()["detail"])
        self.assertTrue(r.json()["ref"])
        self.assertNotIn("secret", r.text)
        self.assertNotIn("passwd", r.text)

    def test_headers_on_a_refusal_survive(self):
        def slow():
            raise HTTPException(429, "Wait.", headers={"Retry-After": "12"})
        app.add_api_route("/api/_test_slow", slow)
        app.router.routes.insert(0, app.router.routes.pop())
        try:
            r = TestClient(app, raise_server_exceptions=False).get("/api/_test_slow")
        finally:
            app.router.routes.pop(0)
        self.assertEqual(r.status_code, 429)
        self.assertEqual(r.headers.get("retry-after"), "12")


if __name__ == "__main__":
    unittest.main()


class Hosts(unittest.TestCase):
    def test_passkey_hosts_exact_and_patterns(self):
        from app import config
        old = config.ALLOWED_HOSTS
        config.ALLOWED_HOSTS = {"aegis.example.edu", "*.ngrok-free.dev"}
        try:
            ok = config.passkey_host_ok
            self.assertTrue(ok("localhost"))
            self.assertTrue(ok("aegis.example.edu"))
            self.assertTrue(ok("monkhood-wager-crimp.ngrok-free.dev"))
            self.assertTrue(ok("A.B.NGROK-FREE.DEV"))
            self.assertFalse(ok("ngrok-free.dev"))  # the pattern means a name under it, not the bare domain
            self.assertFalse(ok("evil-ngrok-free.dev"))
            self.assertFalse(ok("ngrok-free.dev.evil.com"))
            self.assertFalse(ok("127.0.0.1"))
        finally:
            config.ALLOWED_HOSTS = old
