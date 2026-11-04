"""The deadlines the app counts down carry their legal basis, and a clock that is not in force yet says so."""
import os
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

os.environ.setdefault("SECUREAPP_DATA", tempfile.mkdtemp())
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import kb, legal  # noqa: E402

REQUIRED = ("id", "title", "hours", "law", "in_force_from", "starts_when", "applies_to", "publisher", "last_checked", "checked_against", "date_note")


class ClockRules(unittest.TestCase):
    def by_id(self, today):
        return {c["id"]: c for c in legal.clock_rules(today)}

    def test_every_clock_states_its_basis(self):
        for c in kb.LEGAL_CLOCKS:
            for k in REQUIRED:
                self.assertTrue(c.get(k), f"{c.get('id')} is missing {k}")
            date.fromisoformat(c["in_force_from"])
            date.fromisoformat(c["last_checked"])

    def test_the_two_clocks_the_app_counts(self):
        r = self.by_id(date(2026, 11, 4))
        self.assertEqual(r["certin"]["hours"], 6)
        self.assertEqual(r["dpdp"]["hours"], 72)

    def test_certin_is_in_force_and_dpdp_rule_7_is_not_yet(self):
        r = self.by_id(date(2026, 11, 4))
        self.assertEqual(r["certin"]["status"], "in_force")
        self.assertEqual(r["dpdp"]["status"], "not_yet")
        self.assertGreater(r["dpdp"]["days_until"], 0)

    def test_dpdp_becomes_a_deadline_once_it_commences_and_not_a_day_before(self):
        start = legal.DPDP_R7_COMMENCEMENT
        self.assertEqual(self.by_id(date.fromordinal(start.toordinal() - 1))["dpdp"]["status"], "not_yet")
        self.assertEqual(self.by_id(start)["dpdp"]["status"], "in_force")

    def test_the_clock_data_agrees_with_the_date_the_legal_engine_already_uses(self):
        self.assertEqual(date.fromisoformat(self.by_id(date(2030, 1, 1))["dpdp"]["in_force_from"]), legal.DPDP_R7_COMMENCEMENT)

    def test_the_basis_is_not_part_of_the_general_legal_metadata(self):
        self.assertNotIn("clocks", kb.LEGAL_META)


if __name__ == "__main__":
    unittest.main()
