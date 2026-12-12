import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("generate_project_status", ROOT / "tools/generate_project_status.py")
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class ProjectStatusTests(unittest.TestCase):
    def test_module_ledger_keeps_all_planned_work(self):
        app = ROOT / "src/EMI.Application"
        names = MOD.module_names((app / "Catalog.cs").read_text(encoding="utf-8"))
        sources = [(app / name).read_text(encoding="utf-8") for name in MOD.LEDGERS]
        modules = MOD.parse_ledger(sources, names)
        self.assertEqual(len(modules), 40)
        report = MOD.render_status(modules, "a" * 40, "2026-12-09")
        done = sum(evidence is not None for module in modules for _, evidence in module[3])
        total = sum(len(module[3]) for module in modules)
        self.assertIn(f"{done}/{total} criteria", report)
        self.assertEqual(report.count("### Module "), 40)
        self.assertIn("not a time estimate, release score", report)
        self.assertIn("- Open:", report)

    def test_unrecognized_criterion_never_silently_disappears(self):
        with self.assertRaisesRegex(ValueError, "Unrecognized module criterion"):
            MOD.parse_ledger(['new("01", ModulePlatformValidation.NotVerified,', 'new("broken", 17),'], [])

    def test_snapshot_binds_each_criterion_even_if_totals_do_not_change(self):
        modules = [("01", "Example", "PortableFixtures", [("First", "A"), ("Second", None)])]
        before = MOD.render_status(modules, None, "2026-12-12")
        modules[0][3][0] = ("First", "B")
        after = MOD.render_status(modules, None, "2026-12-12")
        self.assertNotEqual(before.splitlines()[2], after.splitlines()[2])

    def test_checked_in_status_matches_all_module_rows(self):
        app = ROOT / "src/EMI.Application"
        modules = MOD.parse_ledger([(app / name).read_text(encoding="utf-8") for name in MOD.LEDGERS],
                                   MOD.module_names((app / "Catalog.cs").read_text(encoding="utf-8")))
        page = (ROOT / "docs/project-status.md").read_text(encoding="utf-8")
        self.assertTrue(MOD.snapshot_matches(page, modules))

    def test_snapshot_rejects_tampering_and_bad_dates(self):
        modules = [("01", "Example", "PortableFixtures", [("First", "A")])]
        page = MOD.render_status(modules, None, "2026-12-12")
        for changed in ("", page.replace("SHA-256", "SHA"), page.replace("2026-12", "2026-13"),
                        page.replace("First", "Other"), page.replace("1/1", "0/1"),
                        page.replace("Ledger snapshot", "Missing")):
            self.assertFalse(MOD.snapshot_matches(changed, modules))

    def test_commit_header_requires_matching_short_and_long_sha(self):
        modules = [("01", "Example", "PortableFixtures", [("First", "A")])]
        page = MOD.render_status(modules, "a" * 40, "2026-12-12")
        self.assertTrue(MOD.snapshot_matches(page, modules))
        self.assertFalse(MOD.snapshot_matches(page.replace("[aaaaaaaa]", "[bbbbbbbb]"), modules))
