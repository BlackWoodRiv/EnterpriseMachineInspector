import copy
from pathlib import Path
import sys
import unittest

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))
import validate_wave70_criteria as audit


class Wave70CriteriaTests(unittest.TestCase):
    def setUp(self):
        self.items = [(f"criterion {index}", None if index <= 60 else
                       "FIXTURE-TASK" if index == 61 else "BASELINE")
                      for index in range(1, 233)]
        self.modules = [("01", "Synthetic", "PortableFixtures", self.items)]
        self.plan = "\n".join(
            [f"| W70-{index:02} | [01.{index}](project-status.md#module-01): criterion {index} | fixture | acceptance |"
             for index in range(1, 62)] +
            [f"| W70-{index:02} | quality {index} | separate acceptance |" for index in range(62, 71)])
        self.status = "| FIXTURE-TASK | Verified (portable fixture) | Example | Read only |"

    def test_reconciles_baseline_and_delivered_wave_criteria(self):
        result = audit.validate(self.plan, self.modules, self.status)
        self.assertEqual((result.delivered, result.total, len(result.open_tasks), result.credited_wave_criteria),
                         (172, 232, 60, 1))

    def test_lists_open_tasks_by_documented_prerequisite_without_suggesting_approval(self):
        plan = self.plan.replace("criterion 1 | fixture |", "criterion 1 | Scoped Windows |", 1)
        plan = plan.replace("criterion 61 | fixture |", "criterion 61 | Already delivered |", 1)
        result = audit.validate(plan, self.modules, self.status)
        rendered = "\n".join(audit.format_remaining(result))
        self.assertIn("not authorization or release readiness", rendered)
        self.assertIn("Scoped Windows: 1", rendered)
        self.assertIn("fixture: 59", rendered)
        self.assertIn("W70-01 | 01.1 | Scoped Windows", rendered)
        self.assertNotIn("W70-61", rendered)
        self.assertNotIn("Already delivered", rendered)

    def test_rejects_empty_prerequisite(self):
        plan = self.plan.replace("criterion 1 | fixture |", "criterion 1 |   |", 1)
        with self.assertRaisesRegex(ValueError, "Documented prerequisite missing"):
            audit.validate(plan, self.modules, self.status)

    def test_rejects_duplicate_and_missing_task_ids(self):
        with self.assertRaisesRegex(ValueError, "Duplicate Wave 70 task"):
            audit.validate(self.plan.replace("W70-02", "W70-01"), self.modules, self.status)
        with self.assertRaisesRegex(ValueError, "Missing Wave 70 tasks: W70-70"):
            audit.validate(self.plan.rsplit("\n", 1)[0], self.modules, self.status)

    def test_rejects_duplicate_links_unknown_criteria_and_changed_wording(self):
        with self.assertRaisesRegex(ValueError, "Duplicate criterion"):
            audit.validate(self.plan.replace("[01.2]", "[01.1]", 1), self.modules, self.status)
        with self.assertRaisesRegex(ValueError, "Unknown criterion"):
            audit.validate(self.plan.replace("[01.2]", "[01.233]", 1), self.modules, self.status)
        with self.assertRaisesRegex(ValueError, "differs from ledger"):
            audit.validate(self.plan.replace("criterion 2 |", "weaker wording |"), self.modules, self.status)
        with self.assertRaisesRegex(ValueError, "Wrong module link"):
            audit.validate(self.plan.replace("#module-01", "#module-02", 1), self.modules, self.status)

    def test_rejects_unmapped_open_criterion_and_disguised_quality_credit(self):
        modules = copy.deepcopy(self.modules)
        modules[0][3][61] = ("criterion 62", None)
        with self.assertRaisesRegex(ValueError, "Unmapped open criteria: 01.62"):
            audit.validate(self.plan, modules, self.status)
        mapped_gate = self.plan.replace("quality 62", "[01.62](project-status.md#module-01): criterion 62")
        with self.assertRaisesRegex(ValueError, "cannot map a criterion"):
            audit.validate(mapped_gate, self.modules, self.status)

    def test_reservation_and_unverified_result_do_not_supply_evidence(self):
        for state in ("In progress", "Verified locally; CI pending", "Blocked"):
            with self.subTest(state=state), self.assertRaisesRegex(ValueError, "W70-61"):
                audit.validate(self.plan, self.modules, self.status.replace("Verified (portable fixture)", state))

    def test_rejects_rubric_shrink(self):
        smaller = [("01", "Synthetic", "PortableFixtures", self.items[:-1])]
        with self.assertRaisesRegex(ValueError, "Expected 232"):
            audit.validate(self.plan, smaller, self.status)
