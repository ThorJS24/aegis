"""HTTPS mode: certificate generation, HSTS, Secure cookie, plain HTTP refused. Starts a real server process."""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[2]


class TlsMode(unittest.TestCase):
    def test_https_hsts_secure_cookie(self):
        data = tempfile.mkdtemp(prefix="aegis-tls-")
        port = 18443
        env = {**os.environ, "SECUREAPP_DATA": data, "PORT": str(port), "SECUREAPP_TLS": "1", "DATABASE_URL": "", "REDIS_URL": ""}
        p = subprocess.Popen([sys.executable, str(ROOT / "run.py")], env=env, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            r = None
            for _ in range(60):
                try:
                    r = httpx.get(f"https://127.0.0.1:{port}/api/auth/status", verify=False, timeout=1)
                    break
                except Exception:
                    time.sleep(0.5)
            self.assertIsNotNone(r, "TLS server did not start")
            self.assertIn("max-age=31536000", r.headers.get("strict-transport-security", ""))
            s = httpx.post(f"https://127.0.0.1:{port}/api/auth/setup", verify=False, timeout=15,
                           json={"username": "admin", "password": "Str0ng!Passw0rd", "org_name": "TLS Org", "kind": "retailer", "demo": False})
            cookie = s.headers.get("set-cookie", "").lower()
            for flag in ("httponly", "secure", "samesite=strict"):
                self.assertIn(flag, cookie)
            with self.assertRaises(Exception):
                httpx.get(f"http://127.0.0.1:{port}/api/auth/status", timeout=2)  # plain HTTP is not served
        finally:
            p.kill()
            shutil.rmtree(data, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
