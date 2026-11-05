"""Key management: sealed values name their key, rotation keeps everything readable, and old signatures keep verifying."""
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_api import PW, Base  # noqa: E402  (also sets up the temp data directory)

from app import config, crypto, db, keys, uploads  # noqa: E402


class SealTokens(unittest.TestCase):
    def test_new_values_name_their_key_and_round_trip(self):
        t = crypto.seal(b"secret", b"aad")
        self.assertEqual(crypto.sealed_with(t), crypto._ring.get().current)
        self.assertEqual(crypto.unseal(t, b"aad"), b"secret")
        with self.assertRaises(ValueError):
            crypto.unseal(t, b"other")

    def test_a_value_from_before_key_ids_still_opens(self):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        import secrets

        nonce = secrets.token_bytes(12)
        legacy = crypto.b64(nonce + AESGCM(crypto.master_key()).encrypt(nonce, b"old", b"a"))
        self.assertIsNone(crypto.sealed_with(legacy))
        self.assertEqual(crypto.unseal(legacy, b"a"), b"old")


class Rotation(Base):
    def _body(self):
        return {"password": PW}

    def test_requires_password_and_admin(self):
        self.enrol_mfa()
        r = self.client.post("/api/admin/keys/master/rotate", headers=self.h, json={"password": "wrong"})
        self.assertEqual(r.status_code, 403)

    def test_inventory_lists_three_keys_and_pepper_is_not_rotatable(self):
        self.enrol_mfa()
        inv = self.client.get("/api/admin/keys").json()
        by = {k["id"]: k for k in inv["keys"]}
        self.assertEqual(set(by), {"master", "signing", "pepper"})
        self.assertFalse(by["pepper"]["rotatable"])
        self.assertTrue(by["pepper"]["reason"])
        self.assertTrue(by["master"]["rotatable"])

    def test_master_rotation_reseals_totp_and_files_and_old_backups_stay_readable(self):
        secret = self.enrol_mfa()
        for n in keys._stored_files():  # files other test modules left behind under keys that no longer exist cannot be re-sealed
            try:
                uploads.read(n)
            except ValueError:
                (config.UPLOAD_DIR / n).unlink()
        stored, _ = uploads.write(b"evidence bytes")
        old_id = crypto._ring.get().current
        r = self.client.post("/api/admin/keys/master/rotate", headers=self.h, json=self._body())
        self.assertEqual(r.status_code, 200, r.text)
        out = r.json()
        self.assertEqual(out["old"], old_id)
        self.assertNotEqual(out["new"], old_id)
        self.assertEqual(out["remaining"], 0)
        self.assertEqual(out["failures"], [])
        self.assertEqual(crypto._ring.get().current, out["new"])
        self.assertEqual(uploads.file_key_id(stored), out["new"])
        self.assertEqual(uploads.read(stored), b"evidence bytes")
        conn = db.connect()
        try:
            row = db.one(conn, "SELECT id, totp_sealed FROM users WHERE username='boss'")
            self.assertEqual(crypto.sealed_with(row["totp_sealed"]), out["new"])
            self.assertEqual(crypto.unseal(row["totp_sealed"], f"totp:{row['id']}".encode()).decode(), secret)
            self.assertEqual(keys.usage(conn).get(old_id, 0), 0)
        finally:
            conn.close()
        inv = {k["id"]: k for k in self.client.get("/api/admin/keys").json()["keys"]}
        self.assertTrue(any(x["id"] == old_id and x["removable"] for x in inv["master"]["retired"]))
        self.assertEqual(self.client.post("/api/admin/keys/reseal", headers=self.h, json=self._body()).json()["resealed_values"], 0)

    def test_retired_key_is_kept_while_in_use_and_can_be_removed_once_free(self):
        self.enrol_mfa()
        old = crypto._ring.get().current
        crypto.reload_keys()
        # seal something under the old key after rotating, so the old key is still needed
        self.client.post("/api/admin/keys/master/rotate", headers=self.h, json=self._body())
        keyfile = config.DATA_DIR / "keys" / f"master.{old}.key"
        self.assertTrue(keyfile.exists())
        stored = "a" * 32
        uploads._store(stored, b"held back", old)
        r = self.client.post("/api/admin/keys/master/remove-retired", headers=self.h, json={**self._body(), "key_id": old})
        self.assertEqual(r.status_code, 409, r.text)
        self.assertTrue(keyfile.exists())
        self.assertEqual(self.client.post("/api/admin/keys/reseal", headers=self.h, json=self._body()).json()["resealed_files"], 1)
        r = self.client.post("/api/admin/keys/master/remove-retired", headers=self.h, json={**self._body(), "key_id": old})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertFalse(keyfile.exists())
        (config.UPLOAD_DIR / stored).unlink()

    def test_environment_master_key_cannot_be_rotated_here(self):
        self.enrol_mfa()
        os.environ["MASTER"] = os.urandom(32).hex()
        try:
            crypto.reload_keys()
            r = self.client.post("/api/admin/keys/master/rotate", headers=self.h, json=self._body())
            self.assertEqual(r.status_code, 409)
            self.assertIn("MASTER_PREVIOUS", r.json()["detail"])
        finally:
            del os.environ["MASTER"]
            crypto.reload_keys()

    def test_signatures_made_before_a_signing_rotation_still_verify(self):
        self.enrol_mfa()
        data = b"audit export"
        sig = crypto.sign(data)
        old_fp = crypto.key_fingerprint()
        r = self.client.post("/api/admin/keys/signing/rotate", headers=self.h, json=self._body())
        self.assertEqual(r.status_code, 200, r.text)
        self.assertNotEqual(crypto.key_fingerprint(), old_fp)
        self.assertTrue(crypto.verify(data, sig))
        self.assertTrue(crypto.verify(data, crypto.sign(data)))
        self.assertFalse(crypto.verify(b"tampered", sig))

    def test_rotation_is_audited_and_in_history(self):
        self.enrol_mfa()
        self.client.post("/api/admin/keys/signing/rotate", headers=self.h, json=self._body())
        conn = db.connect()
        try:
            n = conn.execute("SELECT COUNT(*) FROM audit WHERE event='admin.key_rotated'").fetchone()[0]
            self.assertGreaterEqual(n, 1)
            self.assertTrue(keys.history(conn))
        finally:
            conn.close()

    def test_workers_notice_a_rotation_by_the_file_changing(self):
        before = crypto._ring.get().current
        new = os.urandom(32)
        (config.DATA_DIR / "keys").mkdir(parents=True, exist_ok=True)
        (config.DATA_DIR / "keys" / f"master.{before}.key").write_bytes(crypto.master_key())
        (config.DATA_DIR / "master.key").write_bytes(new)  # another worker rotated
        self.assertEqual(crypto._ring.get().current, crypto.key_id(new))


if __name__ == "__main__":
    unittest.main()
