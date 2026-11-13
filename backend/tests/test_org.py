"""The organisation's structure: templates per kind, ownership of systems on the map, reporting lines and the security roles."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_api import PW, Base, H, TestClient, app  # noqa: E402  (also sets up the temp data directory)

from app import db, orgstruct  # noqa: E402


class Templates(unittest.TestCase):
    def test_each_kind_of_organisation_has_the_three_lines_and_a_governing_body(self):
        for kind, root in orgstruct.TEMPLATES.items():
            flat = []

            def walk(n):
                flat.append(n)
                for c in n[6]:
                    walk(c)
            walk(root)
            lines = {n[2] for n in flat}
            self.assertEqual(root[2], "governance", kind)
            self.assertTrue({"first", "second", "third"} <= lines, f"{kind} needs all three lines of defence")
            audit = next(n for n in flat if n[2] == "third")
            self.assertIn(audit[0], [c[0] for c in root[6]], "internal audit reports to the governing body, not to management")
            self.assertTrue(any("data protection" in n[0].lower() or "privacy" in n[0].lower() or "records" in n[0].lower() for n in flat), kind)


class Structure(Base):
    def setUp(self):
        self.enrol_mfa()

    def get(self):
        return self.client.get("/api/structure").json()

    def test_the_structure_follows_the_organisation_kind_and_owns_the_systems_on_the_map(self):
        s = self.get()
        self.assertEqual(s["kind"], "college")
        names = {u["name"] for u in s["units"]}
        self.assertTrue({"Governing council", "Registrar's office", "IT services", "Internal audit"} <= names)
        root = next(u for u in s["units"] if u["parent_id"] is None)
        audit_unit = next(u for u in s["units"] if u["name"] == "Internal audit")
        self.assertEqual(audit_unit["parent_id"], root["id"])
        ours = [n for n in s["nodes"] if n["kind"] != "internet"]
        self.assertEqual(len([n for n in ours if n["unit_id"]]), len(ours), "every node of ours on the map has an owner (the internet is nobody's)")
        db_node = next(n for n in s["nodes"] if n["kind"] == "database")
        self.assertEqual(next(u for u in s["units"] if u["id"] == db_node["unit_id"])["name"], "Registrar's office", "the data owner, not the IT department that hosts it")

    def test_missing_security_roles_are_reported_with_the_reason_and_close_when_filled(self):
        gaps = {g["role"]: g for g in self.get()["governance"]["gaps"]}
        self.assertIn("dpo", gaps)
        self.assertEqual(gaps["dpo"]["severity"], "high")
        self.assertIn("DPDP", gaps["dpo"]["why"])
        prof = self.client.get("/api/auth/profile").json()
        body = {k: prof[k] for k in ("full_name", "pronouns", "bio", "job_title", "department", "location", "employee_id", "phone", "timezone", "avatar_color", "notice_signin", "time_format",
                                     "date_format", "landing_page", "availability", "ooo_until", "delegate_id", "show_phone", "show_email", "directory_visible", "unit_id", "manager_id")}
        body["responsibilities"] = ["dpo", "certin_poc", "approver", "control_owner", "risk_owner"]
        self.assertEqual(self.client.put("/api/auth/profile", headers=self.h, json=body).status_code, 200)
        after = {g["role"] for g in self.get()["governance"]["gaps"]}
        self.assertFalse({"dpo", "certin_poc", "approver", "control_owner", "risk_owner"} & after)
        self.assertTrue({"incident_handler", "on_call"} <= after, "two people are needed for cover, one is not enough")

    def test_an_auditor_inside_the_it_unit_is_not_independent(self):
        s = self.get()
        it = next(u for u in s["units"] if u["name"] == "IT services")
        prof = self.client.get("/api/auth/profile").json()
        body = {k: prof[k] for k in ("full_name", "pronouns", "bio", "job_title", "department", "location", "employee_id", "phone", "timezone", "avatar_color", "notice_signin", "time_format",
                                     "date_format", "landing_page", "availability", "ooo_until", "delegate_id", "show_phone", "show_email", "directory_visible", "manager_id")}
        body.update(responsibilities=["auditor"], unit_id=it["id"])
        self.client.put("/api/auth/profile", headers=self.h, json=body)
        gaps = self.get()["governance"]["gaps"]
        self.assertTrue(any(g["role"] == "auditor" and "own work" in g["why"] for g in gaps))

    def test_nobody_can_end_up_their_own_boss_and_units_cannot_loop(self):
        for name in ("lo1", "lo2"):
            self.client.post("/api/users", headers=self.h, json={"username": name, "password": PW, "role": "viewer"})
        people = {p["name"]: p["id"] for p in self.get()["people"]}
        a, b = people["lo1"], people["lo2"]
        self.assertEqual(self.client.put(f"/api/structure/members/{a}", headers=self.h, json={"manager_id": a}).status_code, 422)
        self.assertEqual(self.client.put(f"/api/structure/members/{a}", headers=self.h, json={"manager_id": b}).status_code, 200)
        r = self.client.put(f"/api/structure/members/{b}", headers=self.h, json={"manager_id": a})
        self.assertEqual(r.status_code, 422, "a reports to b, so b cannot report to a")
        self.assertIn("loop", r.json()["detail"])
        s = self.get()
        reg = next(u for u in s["units"] if u["name"] == "Registrar's office")
        exam = next(u for u in s["units"] if u["name"] == "Examinations")
        bad = {"name": reg["name"], "kind": reg["kind"], "parent_id": exam["id"], "line": reg["line"], "description": "", "headcount": 1}
        self.assertEqual(self.client.put(f"/api/structure/units/{reg['id']}", headers=self.h, json=bad).status_code, 422)

    def test_units_can_be_added_changed_and_deleted_and_children_move_up(self):
        s = self.get()
        reg = next(u for u in s["units"] if u["name"] == "Registrar's office")
        r = self.client.post("/api/structure/units", headers=self.h, json={"name": "Alumni office", "kind": "Office", "parent_id": reg["id"], "line": "first", "headcount": 4})
        self.assertEqual(r.status_code, 200, r.text)
        exam = next(u for u in s["units"] if u["name"] == "Examinations")
        self.assertEqual(self.client.delete(f"/api/structure/units/{reg['id']}", headers=self.h).status_code, 200)
        moved = next(u for u in self.get()["units"] if u["id"] == exam["id"])
        self.assertEqual(moved["parent_id"], reg["parent_id"], "sub-units move up one level rather than vanishing")
        root = next(u for u in s["units"] if u["parent_id"] is None)
        self.assertEqual(self.client.delete(f"/api/structure/units/{root['id']}", headers=self.h).status_code, 409)

    def test_reset_needs_the_password_and_restores_the_template(self):
        s = self.get()
        self.client.post("/api/structure/units", headers=self.h, json={"name": "Extra unit", "kind": "Office", "parent_id": s["units"][0]["id"], "line": "first"})
        self.assertEqual(self.client.post("/api/structure/reset", headers=self.h, json={"password": "nope"}).status_code, 403)
        self.assertEqual(self.client.post("/api/structure/reset", headers=self.h, json={"password": PW}).status_code, 200)
        self.assertNotIn("Extra unit", {u["name"] for u in self.get()["units"]})

    def test_owners_can_be_changed_by_an_analyst_and_the_directory_shows_unit_and_manager(self):
        s = self.get()
        node = s["nodes"][0]
        it = next(u for u in s["units"] if u["name"] == "IT services")
        self.assertEqual(self.client.put("/api/structure/owners", headers=self.h, json={"node_id": node["id"], "unit_id": it["id"]}).status_code, 200)
        self.assertEqual(self.client.put("/api/structure/owners", headers=self.h, json={"node_id": "nope", "unit_id": it["id"]}).status_code, 404)
        me = self.client.get("/api/auth/me").json()["id"]
        self.client.put(f"/api/structure/members/{me}", headers=self.h, json={"unit_id": it["id"]})
        row = next(p for p in self.client.get("/api/people").json()["people"] if p["id"] == me)
        self.assertEqual(row["unit"], "IT services")


if __name__ == "__main__":
    unittest.main()
