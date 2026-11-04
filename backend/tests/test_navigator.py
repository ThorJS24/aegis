"""ATT&CK Navigator layer export: the file follows layer format 4.5 and contains only what the incident's alerts support."""
import json
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import navigator  # noqa: E402

TACTICS = {"reconnaissance", "resource-development", "initial-access", "execution", "persistence", "privilege-escalation", "defense-evasion", "credential-access",
           "discovery", "lateral-movement", "collection", "command-and-control", "exfiltration", "impact"}
INC = {"id": 7, "title": "Phishing > login > bulk download", "ts_open": 1_700_000_000.0}


def alert(ts, title, sev, tactic, tech, sim=0):
    return {"ts": ts, "title": title, "severity": sev, "tactic": tactic, "technique": tech, "sim": sim}


class Layer(unittest.TestCase):
    def build(self, alerts=None, org="Test College"):
        return navigator.layer(INC, alerts if alerts is not None else [
            alert(1_700_000_100, "Phishing click", 4, "Initial Access", "T1566"), alert(1_700_000_200, "Bulk download", 5, "Exfiltration", "T1530")], org)

    def test_has_the_fields_the_format_requires(self):
        d = self.build()
        self.assertTrue(d["name"])
        self.assertEqual(d["domain"], "enterprise-attack")  # one of enterprise-attack, mobile-attack, ics-attack
        self.assertEqual(d["versions"]["layer"], "4.5")
        self.assertNotIn("attack", d["versions"], "no ATT&CK release is claimed")
        json.dumps(d)  # serialisable

    def test_techniques_are_valid_and_ordered_by_when_they_were_seen(self):
        d = self.build()
        self.assertEqual([t["techniqueID"] for t in d["techniques"]], ["T1566", "T1530"])
        for t in d["techniques"]:
            self.assertRegex(t["techniqueID"], r"^T\d{4}(\.\d{3})?$")
            self.assertIn(t["tactic"], TACTICS)
            self.assertTrue(1 <= t["score"] <= 5)
        self.assertEqual(d["techniques"][0]["metadata"][0], {"name": "step", "value": "1"})

    def test_same_technique_in_one_tactic_is_merged_and_takes_the_highest_severity(self):
        d = self.build([alert(10, "First", 2, "Credential Access", "T1110"), alert(20, "Second", 5, "Credential Access", "T1110"), alert(15, "First", 3, "Credential Access", "T1110")])
        self.assertEqual(len(d["techniques"]), 1)
        t = d["techniques"][0]
        self.assertEqual(t["score"], 5)
        self.assertEqual({m["name"]: m["value"] for m in t["metadata"]}["alerts"], "3")
        self.assertEqual(t["comment"].count("First"), 1, "a repeated title is listed once")

    def test_alerts_without_a_real_technique_id_are_left_out_not_invented(self):
        d = self.build([alert(1, "No id", 3, "Impact", ""), alert(2, "Words", 3, "Impact", "Brute force"), alert(3, "Sub-technique", 3, "Credential Access", "T1110.001 Password Guessing")])
        self.assertEqual([t["techniqueID"] for t in d["techniques"]], ["T1110.001"])

    def test_tactic_shortnames(self):
        self.assertEqual(navigator.shortname("Command and Control"), "command-and-control")
        self.assertEqual(navigator.shortname("Privilege Escalation"), "privilege-escalation")
        self.assertEqual(navigator.shortname("Defense Evasion"), "defense-evasion")

    def test_simulated_events_are_labelled_and_an_empty_incident_still_gives_a_valid_layer(self):
        self.assertIn("simulated", self.build([alert(1, "x", 3, "Impact", "T1498", sim=1)])["description"].lower())
        d = self.build([])
        self.assertEqual(d["techniques"], [])
        self.assertTrue(d["name"] and d["domain"])

    def test_the_title_cannot_make_the_name_unbounded(self):
        long = dict(INC, title="x" * 500)
        self.assertLessEqual(len(navigator.layer(long, [], "")["name"]), 120)
        self.assertTrue(re.match(r"^Aegis incident #7", navigator.layer(long, [], "")["name"]))


if __name__ == "__main__":
    unittest.main()
