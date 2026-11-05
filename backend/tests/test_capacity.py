"""Capacity figures are measured on this install and the benchmark is honest about what it measures."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_api import Base  # noqa: E402


class Capacity(Base):
    def test_report_has_measured_tables_projection_and_disk(self):
        self.enrol_mfa()
        r = self.client.get("/api/capacity")
        self.assertEqual(r.status_code, 200, r.text)
        d = r.json()
        self.assertEqual([t["name"] for t in d["tables"]], ["events", "alerts", "audit trail"])
        self.assertFalse(d["tables"][2]["purged"])
        self.assertGreater(d["database_bytes"], 0)
        self.assertGreater(d["disk"]["free_bytes"], 0)
        self.assertIn("never purged", d["projection"]["note"])

    def test_benchmark_runs_on_temporary_storage_and_is_remembered(self):
        self.enrol_mfa()
        b = self.client.post("/api/capacity/benchmark", headers=self.h)
        self.assertEqual(b.status_code, 200, b.text)
        j = b.json()
        self.assertGreater(j["events_per_second"], 100)
        self.assertIn("upper bound", j["what"])
        self.assertEqual(self.client.get("/api/capacity").json()["benchmark"]["events_per_second"], j["events_per_second"])


if __name__ == "__main__":
    unittest.main()
