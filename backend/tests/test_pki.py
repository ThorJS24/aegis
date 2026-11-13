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


if __name__ == "__main__":
    unittest.main()
