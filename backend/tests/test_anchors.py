"""Audit anchoring: an anchor pins the chain head outside the database, and tampering shows up when the trail is checked against it."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_api import Base  # noqa: E402  (also sets up the temp data directory)

from app import anchors, audit, db, selfcheck  # noqa: E402


class Anchoring(Base):
    def setUp(self):
        self.enrol_mfa()
        self.f = Path(tempfile.mkdtemp()) / "anchors.jsonl"
        r = self.client.put("/api/audit/anchors/config", headers=self.h, json={"path": str(self.f), "webhook": "", "every_hours": 24})
        self.assertEqual(r.status_code, 200, r.text)

    def test_anchor_is_written_to_the_database_and_the_file_and_verifies(self):
        r = self.client.post("/api/audit/anchors", headers=self.h)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(any(x.startswith("file ") for x in r.json()["sinks"]))
        line = json.loads(self.f.read_text().splitlines()[-1])
        self.assertEqual(line["anchor"]["seq"], r.json()["seq"])
        v = self.client.get("/api/audit/anchors/verify").json()
        self.assertTrue(v["ok"], v)
        self.assertGreaterEqual(v["outside_records"], 1)

    def test_an_edited_entry_is_found(self):
        self.client.post("/api/audit/anchors", headers=self.h)
        c = db.connect()
        try:
            row = db.one(c, "SELECT id FROM audit ORDER BY id LIMIT 1")
            old = db.one(c, "SELECT detail FROM audit WHERE id=?", (row["id"],))["detail"]
            c.execute("UPDATE audit SET detail='rewritten' WHERE id=?", (row["id"],))
            c.commit()
            v = anchors.verify(c)
            self.assertFalse(v["ok"])
            self.assertTrue(any("hash chain is broken" in p for p in v["problems"]))
            c.execute("UPDATE audit SET detail=? WHERE id=?", (old, row["id"]))
            c.commit()
        finally:
            c.close()

    def test_a_chain_rewritten_end_to_end_is_still_found_by_the_anchor(self):
        self.client.post("/api/audit/anchors", headers=self.h)
        c = db.connect()
        try:
            a = db.one(c, "SELECT audit_id FROM audit_anchors ORDER BY seq DESC LIMIT 1")["audit_id"]
            rows = db.rows(c, "SELECT * FROM audit ORDER BY id")
            saved = [(r["id"], r["detail"], r["prev_hash"], r["hash"]) for r in rows]
            prev = audit.GENESIS
            for r in rows:  # a careful attacker re-hashes the whole chain after changing one entry, so the chain itself looks fine
                detail = "forged" if r["id"] == a else r["detail"]
                h = audit.entry_hash(prev, r["ts"], r["actor"], r["ip"], r["event"], r["severity"], detail)
                c.execute("UPDATE audit SET detail=?, prev_hash=?, hash=? WHERE id=?", (detail, prev, h, r["id"]))
                prev = h
            c.commit()
            v = anchors.verify(c)
            self.assertTrue(v["chain_ok"])
            self.assertFalse(v["ok"])
            self.assertTrue(any("no longer has the hash that was recorded" in p for p in v["problems"]), v["problems"])
            for i, d, ph, h in saved:
                c.execute("UPDATE audit SET detail=?, prev_hash=?, hash=? WHERE id=?", (d, ph, h, i))
            c.commit()
        finally:
            c.close()

    def test_entries_cut_off_the_end_are_found(self):
        self.client.post("/api/audit/anchors", headers=self.h)
        c = db.connect()
        try:
            a = db.one(c, "SELECT audit_id FROM audit_anchors ORDER BY seq DESC LIMIT 1")["audit_id"]
            saved = db.rows(c, "SELECT * FROM audit WHERE id >= ?", (a,))
            c.execute("DELETE FROM audit WHERE id >= ?", (a,))
            c.commit()
            v = anchors.verify(c)
            self.assertFalse(v["ok"])
            self.assertTrue(any("removed from the end" in p for p in v["problems"]), v["problems"])
            for r in saved:
                c.execute("INSERT INTO audit (id, ts, actor, ip, category, event, severity, detail, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?,?,?)",
                          (r["id"], r["ts"], r["actor"], r["ip"], r["category"], r["event"], r["severity"], r["detail"], r["prev_hash"], r["hash"]))
            c.commit()
        finally:
            c.close()

    def test_a_deleted_database_row_is_caught_by_the_file(self):
        r = self.client.post("/api/audit/anchors", headers=self.h).json()
        c = db.connect()
        try:
            row = db.one(c, "SELECT * FROM audit_anchors WHERE seq=?", (r["seq"],))
            c.execute("DELETE FROM audit_anchors WHERE seq=?", (r["seq"],))
            c.commit()
            v = anchors.verify(c)
            self.assertTrue(any("not in the database" in p for p in v["problems"]), v["problems"])
            c.execute("INSERT INTO audit_anchors (seq, ts, audit_id, audit_hash, entries, payload, sig, sinks) VALUES (?,?,?,?,?,?,?,?)",
                      (row["seq"], row["ts"], row["audit_id"], row["audit_hash"], row["entries"], row["payload"], row["sig"], row["sinks"]))
            c.commit()
        finally:
            c.close()

    def test_a_forged_anchor_record_fails_its_signature(self):
        self.client.post("/api/audit/anchors", headers=self.h)
        c = db.connect()
        try:
            a = db.one(c, "SELECT * FROM audit_anchors ORDER BY seq DESC LIMIT 1")
            rec = json.loads(a["payload"])
            rec["audit_hash"] = "0" * 64
            c.execute("UPDATE audit_anchors SET payload=?, audit_hash=? WHERE seq=?", (json.dumps(rec, sort_keys=True), "0" * 64, a["seq"]))
            c.commit()
            self.assertTrue(any("signature does not verify" in p for p in anchors.verify(c)["problems"]))
            c.execute("UPDATE audit_anchors SET payload=?, audit_hash=? WHERE seq=?", (a["payload"], a["audit_hash"], a["seq"]))
            c.commit()
        finally:
            c.close()

    def test_a_missing_folder_is_refused_and_analysts_can_read(self):
        r = self.client.put("/api/audit/anchors/config", headers=self.h, json={"path": "/no/such/folder/a.jsonl", "webhook": "", "every_hours": 24})
        self.assertEqual(r.status_code, 422)
        self.assertEqual(self.client.get("/api/audit/anchors").status_code, 200)

    def test_the_self_check_reports_anchoring(self):
        self.client.post("/api/audit/anchors", headers=self.h)
        c = db.connect()
        try:
            res = {x["id"]: x for x in selfcheck.run(c)["checks"]}
        finally:
            c.close()
        self.assertEqual(res["anchors"]["status"], "pass", res["anchors"])


if __name__ == "__main__":
    unittest.main()
