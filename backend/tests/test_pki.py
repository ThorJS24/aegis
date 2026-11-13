"""The cryptography lab (CA, certificates, signatures, encryption) and attacks aimed at a chosen node."""
import json
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_api import PW, Base  # noqa: E402  (also sets up the temp data directory)

from app import siem  # noqa: E402


class Pki(Base):
    def setUp(self):
        self.enrol_mfa()

    def issue(self, usage="signing", algo="p256", cn="Registrar"):
        r = self.client.post("/api/pki/certs", headers=self.h, json={"password": PW, "cn": cn, "usage": usage, "algo": algo, "days": 30})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def test_issuing_needs_the_password(self):
        r = self.client.post("/api/pki/certs", headers=self.h, json={"password": "wrong", "cn": "x1", "usage": "tls"})
        self.assertEqual(r.status_code, 403)

    def test_ca_and_leaf_chain(self):
        c = self.issue("tls", "rsa2048", "portal.college.edu")
        chk = self.client.post("/api/pki/check", headers=self.h, json={"certificate": c["cert"]["pem"]}).json()
        self.assertTrue(chk["valid"], chk)
        self.assertIn("BEGIN PRIVATE KEY", c["private_key_pem"])
        st = self.client.get("/api/pki/status").json()
        self.assertEqual(st["ca"]["kind"], "ca")
        self.assertTrue(any(x["serial"] == c["cert"]["serial"] for x in st["certs"]))
        self.assertNotIn("private_key_pem", json.dumps(st))

    def test_sign_verify_and_tamper(self):
        for algo in ("p256", "rsa2048"):
            c = self.issue("signing", algo)
            s = self.client.post("/api/pki/sign", headers=self.h, json={"serial": c["cert"]["serial"], "data": "pay 100 to alice"}).json()
            ok = self.client.post("/api/pki/verify", headers=self.h, json={"data": "pay 100 to alice", "signature": s["signature"], "certificate": s["certificate"]}).json()
            self.assertTrue(ok["trusted"], ok)
            bad = self.client.post("/api/pki/verify", headers=self.h, json={"data": "pay 900 to alice", "signature": s["signature"], "certificate": s["certificate"]}).json()
            self.assertFalse(bad["signature_valid"])
            self.assertFalse(bad["trusted"])

    def test_encryption_key_cannot_sign(self):
        c = self.issue("encryption")
        r = self.client.post("/api/pki/sign", headers=self.h, json={"serial": c["cert"]["serial"], "data": "x"})
        self.assertEqual(r.status_code, 422)

    def test_revoked_certificate_is_no_longer_trusted(self):
        c = self.issue("signing")
        s = self.client.post("/api/pki/sign", headers=self.h, json={"serial": c["cert"]["serial"], "data": "doc"}).json()
        r = self.client.post(f"/api/pki/certs/{c['cert']['serial']}/revoke", headers=self.h, json={"password": PW, "reason": "key lost"})
        self.assertEqual(r.status_code, 200, r.text)
        v = self.client.post("/api/pki/verify", headers=self.h, json={"data": "doc", "signature": s["signature"], "certificate": s["certificate"]}).json()
        self.assertTrue(v["signature_valid"])
        self.assertFalse(v["trusted"])
        self.assertEqual(self.client.post("/api/pki/sign", headers=self.h, json={"serial": c["cert"]["serial"], "data": "x"}).status_code, 422)
        self.assertIn("BEGIN X509 CRL", self.client.get("/api/pki/crl.pem").text)

    def test_certificate_encryption_round_trip_both_key_types(self):
        for algo in ("p256", "rsa2048"):
            c = self.issue("encryption", algo)
            e = self.client.post("/api/pki/encrypt", headers=self.h, json={"mode": "certificate", "serial": c["cert"]["serial"], "data": "grades: A"}).json()
            self.assertNotIn("grades", e["envelope"])
            d = self.client.post("/api/pki/decrypt", headers=self.h, json={"envelope": e["envelope"]}).json()
            self.assertEqual(d["data"], "grades: A")
            env = json.loads(e["envelope"])
            env["ct"] = env["ct"][:-4] + ("AAAA" if not env["ct"].endswith("AAAA") else "BBBB")
            r = self.client.post("/api/pki/decrypt", headers=self.h, json={"envelope": json.dumps(env)})
            self.assertEqual(r.status_code, 422)

    def test_password_encryption(self):
        e = self.client.post("/api/pki/encrypt", headers=self.h, json={"mode": "password", "password": "correct horse", "data": "' OR 1=1--"}).json()
        r = self.client.post("/api/pki/decrypt", headers=self.h, json={"envelope": e["envelope"], "password": "wrong horse!"})
        self.assertEqual(r.status_code, 422)
        d = self.client.post("/api/pki/decrypt", headers=self.h, json={"envelope": e["envelope"], "password": "correct horse"}).json()
        self.assertEqual(d["data"], "' OR 1=1--")

    def test_csr_signing(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID

        k = ec.generate_private_key(ec.SECP256R1())
        csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab.college.edu")])).sign(k, hashes.SHA256())
        r = self.client.post("/api/pki/csr", headers=self.h, json={"password": PW, "csr": csr.public_bytes(serialization.Encoding.PEM).decode(), "usage": "tls"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertFalse(r.json()["cert"]["has_key"])

    def test_every_cipher_and_kdf_round_trips_and_explains_itself(self):
        cat = self.client.get("/api/pki/algorithms").json()
        self.assertEqual(set(cat["ciphers"]), {"aes-256-gcm", "aes-128-gcm", "chacha20-poly1305", "aes-256-cbc-hmac", "aes-256-ctr"})
        kdfs = list(cat["kdfs"])
        for i, alg in enumerate(cat["ciphers"]):
            kdf = kdfs[i % len(kdfs)]
            e = self.client.post("/api/pki/encrypt", headers=self.h, json={"mode": "password", "password": "correct horse", "data": "hello " + alg, "alg": alg, "kdf": kdf}).json()
            self.assertGreaterEqual(len(e["trace"]), 4, alg)
            self.assertEqual(json.loads(e["envelope"])["alg"], alg)
            d = self.client.post("/api/pki/decrypt", headers=self.h, json={"envelope": e["envelope"], "password": "correct horse"}).json()
            self.assertEqual(d["data"], "hello " + alg)
            self.assertTrue(d["trace"])
            bad = self.client.post("/api/pki/decrypt", headers=self.h, json={"envelope": e["envelope"], "password": "wrong horse!!"})
            if cat["ciphers"][alg]["safe"]:
                self.assertEqual(bad.status_code, 422, alg)
                self.assertTrue(bad.json()["trace"])
            else:
                self.assertEqual(bad.status_code, 200)  # unauthenticated: a wrong key gives garbage, not an error
                self.assertNotEqual(bad.json()["data"], "hello " + alg)

    def test_unauthenticated_cipher_is_silently_malleable_and_authenticated_ones_refuse(self):
        def flip(env_json):
            env = json.loads(env_json)
            raw = bytearray(__import__("base64").b64decode(env["ct"]))
            raw[0] ^= 1
            env["ct"] = __import__("base64").b64encode(bytes(raw)).decode()
            return json.dumps(env)
        e = self.client.post("/api/pki/encrypt", headers=self.h, json={"mode": "password", "password": "correct horse", "data": "pay 100", "alg": "aes-256-ctr"}).json()
        d = self.client.post("/api/pki/decrypt", headers=self.h, json={"envelope": flip(e["envelope"]), "password": "correct horse"}).json()
        self.assertEqual(d["data"], "qay 100")  # one flipped bit, one changed letter, and no complaint
        for alg in ("aes-256-gcm", "chacha20-poly1305", "aes-256-cbc-hmac"):
            e = self.client.post("/api/pki/encrypt", headers=self.h, json={"mode": "password", "password": "correct horse", "data": "pay 100", "alg": alg}).json()
            r = self.client.post("/api/pki/decrypt", headers=self.h, json={"envelope": flip(e["envelope"]), "password": "correct horse"})
            self.assertEqual(r.status_code, 422, alg)

    def test_certificate_mode_with_each_cipher(self):
        for algo in ("p256", "rsa2048"):
            c = self.issue("encryption", algo)
            for alg in ("chacha20-poly1305", "aes-256-cbc-hmac", "aes-128-gcm"):
                e = self.client.post("/api/pki/encrypt", headers=self.h, json={"mode": "certificate", "serial": c["cert"]["serial"], "data": "x" * 100, "alg": alg}).json()
                d = self.client.post("/api/pki/decrypt", headers=self.h, json={"envelope": e["envelope"]}).json()
                self.assertEqual(d["data"], "x" * 100)

    def test_unknown_cipher_refused_and_kdf_cost_is_capped(self):
        r = self.client.post("/api/pki/encrypt", headers=self.h, json={"mode": "password", "password": "correct horse", "data": "x", "alg": "rot13"})
        self.assertEqual(r.status_code, 422)
        e = json.loads(self.client.post("/api/pki/encrypt", headers=self.h, json={"mode": "password", "password": "correct horse", "data": "x", "kdf": "pbkdf2"}).json()["envelope"])
        e["kdf"]["iterations"] = 10 ** 9  # a hostile message must not make the server work for hours
        t0 = time.time()
        self.client.post("/api/pki/decrypt", headers=self.h, json={"envelope": json.dumps(e), "password": "correct horse"})
        self.assertLess(time.time() - t0, 20)

    def test_hash_and_hmac(self):
        h = self.client.post("/api/pki/hash", headers=self.h, json={"data": "abc"}).json()
        self.assertEqual(h["hex"], "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")


class NodeTargets(Base):
    def setUp(self):
        self.enrol_mfa()

    def test_targets_cover_every_node_and_filter_scenarios(self):
        nodes = self.client.get("/api/network").json()["nodes"]
        t = self.client.get("/api/siem/targets").json()
        self.assertEqual({x["id"] for x in t["targets"]}, {n["id"] for n in nodes if n["kind"] != "internet"})
        db = next(x for x in t["targets"] if x["kind"] == "database")
        self.assertIn("data_exfil", db["scenarios"])
        self.assertNotIn("iot_spoof", db["scenarios"])

    def test_attack_a_chosen_node_and_the_events_name_it(self):
        self.settle_scenarios()
        t = self.client.get("/api/siem/targets").json()["targets"]
        pc = next(x for x in t if x["kind"] == "endpoint")
        r = self.client.post("/api/siem/simulate", headers=self.h, json={"scenario": "lateral_movement", "targets": [pc["id"]]})
        self.assertEqual(r.status_code, 200, r.text)
        self.settle_scenarios()
        rows = self.client.get("/api/siem/targets").json()["targets"]
        self.assertGreater(next(x for x in rows if x["id"] == pc["id"])["recent_events"], 0)

    def test_several_nodes_at_once_and_wrong_kind_refused(self):
        self.settle_scenarios()
        t = self.client.get("/api/siem/targets").json()["targets"]
        two = [x["id"] for x in t if x["kind"] in ("server", "database")][:2]
        r = self.client.post("/api/siem/simulate", headers=self.h, json={"scenario": "data_exfil", "targets": two})
        self.assertEqual(r.json()["started"], len(two))
        self.settle_scenarios()
        cam = next(x for x in t if x["kind"] == "iot")
        bad = self.client.post("/api/siem/simulate", headers=self.h, json={"scenario": "ransomware", "targets": [cam["id"]]})
        self.assertEqual(bad.status_code, 422)
        self.assertEqual(self.client.post("/api/siem/simulate", headers=self.h, json={"scenario": "port_scan", "targets": ["nope"]}).status_code, 404)

    def test_ransomware_on_a_node_raises_the_alert_for_that_host(self):
        self.settle_scenarios()
        t = self.client.get("/api/siem/targets").json()["targets"]
        pc = next(x for x in t if x["kind"] == "endpoint")
        self.client.post("/api/siem/simulate", headers=self.h, json={"scenario": "ransomware", "targets": [pc["id"]]})
        self.settle_scenarios()
        alerts = self.client.get("/api/siem/alerts").json()
        self.assertTrue(any(a["rule"] == "mass_rename" and a["entity"] == siem.make_target({"id": pc["id"], "label": pc["label"], "kind": pc["kind"], "zone": pc["zone"]})["host"] for a in alerts), alerts[:3])


class Infrastructure(Base):
    def setUp(self):
        self.enrol_mfa()

    def test_campus_template_is_clean_and_uses_every_new_kind(self):
        from app import network
        nodes, edges = network.template("campus")
        self.assertTrue(set(siem.NEW_KINDS) <= {n["kind"] for n in nodes})
        self.assertEqual(network.analyse(nodes, edges, [])["findings"], [])
        flat = network.analyse(*network.template("flat"), [])
        self.assertEqual(flat["score"], 0)
        self.assertEqual(network.analyse(*network.template("segmented"), [])["score"], 100)

    def test_misplaced_infrastructure_is_flagged(self):
        from app import network
        nodes, edges = network.template("campus")
        for n in nodes:
            if n["id"] == "plc":
                n["zone"] = "corp"
            if n["id"] == "dc":
                n["zone"] = "guest"
            if n["id"] == "bak":
                n["zone"] = "corp"
        edges = edges + [{"id": "x1", "src": "net", "dst": "bast", "proto": "tcp", "port": 22}, {"id": "x2", "src": "net", "dst": "voip", "proto": "udp", "port": 5060}]
        titles = " | ".join(f["title"] for f in network.analyse(nodes, edges, [])["findings"])
        for want in ("not in its own OT zone", "Domain controller is outside", "Backups can be reached", "Jump host is reachable from the internet", "VoIP system reachable"):
            self.assertIn(want, titles)

    def test_the_new_kinds_are_accepted_by_the_api_and_every_one_is_attackable(self):
        r = self.client.post("/api/network/template/campus", headers=self.h)
        self.assertEqual(r.status_code, 200, r.text)
        t = self.client.get("/api/siem/targets").json()["targets"]
        kinds = {x["kind"] for x in t}
        self.assertTrue(siem.NEW_KINDS <= kinds)
        for x in t:
            self.assertTrue(x["scenarios"], x["label"])

    def test_each_new_attack_raises_its_own_alert(self):
        self.settle_scenarios()
        self.client.post("/api/network/template/campus", headers=self.h)
        t = {x["kind"]: x for x in self.client.get("/api/siem/targets").json()["targets"]}
        want = {"dns_tunnel": ("dns", "dns_tunnel"), "ad_attack": ("dc", "ad_spray"), "ot_tamper": ("ot", "ot_write"), "backup_destroy": ("backup", "backup_destroy"), "container_escape": ("container", "container_escape")}
        for scen, (kind, _) in want.items():
            r = self.client.post("/api/siem/simulate", headers=self.h, json={"scenario": scen, "targets": [t[kind]["id"]]})
            self.assertEqual(r.status_code, 200, (scen, r.text))
            self.settle_scenarios()
        rules = {a["rule"] for a in self.client.get("/api/siem/alerts?limit=200").json()}
        for scen, (_, rule) in want.items():
            self.assertIn(rule, rules, scen)
        self.assertIn("kerberoast", rules)


if __name__ == "__main__":
    unittest.main()


class Ownership(Base):
    """A certificate's private key belongs to whoever issued it, unless they share it."""

    def setUp(self):
        self.enrol_mfa()

    def analyst(self, name):
        from app import db as _db, security
        self.client.post("/api/users", headers=self.h, json={"username": name, "password": PW, "role": "analyst"})
        conn = _db.connect()
        uid = _db.one(conn, "SELECT id FROM users WHERE username=?", (name,))["id"]
        conn.execute("UPDATE users SET mfa_enabled=1, must_change=0 WHERE id=?", (uid,))  # counts as a strong second step for the policy; the session is made directly
        conn.commit()
        sid, csrf = security.new_session(conn, uid)
        conn.close()
        from fastapi.testclient import TestClient
        from app.main import app as _app
        c = TestClient(_app)
        c.cookies.set(security.COOKIE, sid)
        return c, {"x-requested-with": "aegis", "x-csrf-token": csrf}

    def issue(self, usage="signing", shared=False):
        r = self.client.post("/api/pki/certs", headers=self.h, json={"password": PW, "cn": "Team signer" if shared else "Private signer", "usage": usage, "algo": "p256", "days": 30, "shared": shared})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()["cert"]["serial"]

    def test_an_unshared_certificate_cannot_be_used_by_another_analyst(self):
        mine = self.issue()
        c, h = self.analyst("ana1")
        r = c.post("/api/pki/sign", headers=h, json={"serial": mine, "data": "x"})
        self.assertEqual(r.status_code, 422, r.text)
        listed = {x["serial"]: x for x in c.get("/api/pki/status").json()["certs"]}
        self.assertFalse(listed[mine]["can_use"])
        self.assertEqual(self.client.post("/api/pki/sign", headers=self.h, json={"serial": mine, "data": "x"}).status_code, 200, "the issuer still can")

    def test_a_shared_certificate_can_be_used_by_the_team(self):
        shared = self.issue(shared=True)
        c, h = self.analyst("ana2")
        self.assertEqual(c.post("/api/pki/sign", headers=h, json={"serial": shared, "data": "x"}).status_code, 200)
        self.assertTrue({x["serial"]: x for x in c.get("/api/pki/status").json()["certs"]}[shared]["can_use"])

    def test_decrypting_for_a_certificate_needs_the_same_right(self):
        priv = self.issue("encryption")
        env = self.client.post("/api/pki/encrypt", headers=self.h, json={"mode": "certificate", "serial": priv, "data": "secret"}).json()["envelope"]
        c, h = self.analyst("ana3")
        self.assertEqual(c.post("/api/pki/decrypt", headers=h, json={"envelope": env}).status_code, 422)
        self.assertEqual(self.client.post("/api/pki/decrypt", headers=self.h, json={"envelope": env}).json()["data"], "secret")
        # anyone may still encrypt TO it: that needs only the public half
        self.assertEqual(c.post("/api/pki/encrypt", headers=h, json={"mode": "certificate", "serial": priv, "data": "hello"}).status_code, 200)
