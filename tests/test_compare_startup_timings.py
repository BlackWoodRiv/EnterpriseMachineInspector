import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TOOL = Path(__file__).resolve().parents[1] / "tools" / "compare_startup_timings.py"
SPEC = importlib.util.spec_from_file_location("compare_startup_timings", TOOL)
COMPARATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(COMPARATOR)


def artifact(median=0, p95=1, samples=4):
    return {"schema_version": 1, "scope": "non_collecting_cli", "cases": {
        name: {"samples": samples, "median_ms": median, "p95_nearest_rank_ms": p95}
        for name in ("modules", "quick_plan")
    }}


class StartupTimingComparisonTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.baseline = Path(directory.name) / "baseline.json"
        self.candidate = Path(directory.name) / "candidate.json"

    def run_cli(self, old, new, tolerance="0", confirm_host=True):
        self.baseline.write_text(json.dumps(old), encoding="utf-8")
        self.candidate.write_text(json.dumps(new), encoding="utf-8")
        command = [sys.executable, str(TOOL), "--baseline", str(self.baseline),
                   "--candidate", str(self.candidate), "--tolerance-ms", tolerance]
        if confirm_host:
            command.append("--same-host")
        return subprocess.run(command, capture_output=True, text=True, timeout=5)

    def test_exact_decimal_tolerance_and_zero_baseline(self):
        result = self.run_cli(artifact(0, 0.1), artifact(0.1, 0.2), "0.1")
        self.assertEqual(result.returncode, 0, result.stderr)
        output = json.loads(result.stdout)
        self.assertFalse(output["regression"])
        self.assertEqual(output["cases"]["modules"]["median_ms"], {
            "baseline_ms": 0.0, "candidate_ms": 0.1, "delta_ms": 0.1, "regression": False,
        })

    def test_regression_and_improvement_are_independent(self):
        candidate = artifact()
        candidate["cases"]["modules"]["p95_nearest_rank_ms"] = 2
        candidate["cases"]["quick_plan"]["p95_nearest_rank_ms"] = 0.5
        result = self.run_cli(artifact(), candidate, "0.25")
        self.assertEqual(result.returncode, 3, result.stderr)
        output = json.loads(result.stdout)
        self.assertTrue(output["regression"])
        self.assertFalse(output["cases"]["quick_plan"]["p95_nearest_rank_ms"]["regression"])
        self.assertEqual(output["cases"]["quick_plan"]["p95_nearest_rank_ms"]["delta_ms"], -0.5)

    def test_rejects_mismatched_counts_and_no_same_host_confirmation(self):
        result = self.run_cli(artifact(samples=4), artifact(samples=5))
        self.assertEqual((result.returncode, result.stdout), (1, ""))
        self.assertIn("sample counts must match", result.stderr)
        result = self.run_cli(artifact(), artifact(), confirm_host=False)
        self.assertEqual((result.returncode, result.stdout), (2, ""))
        self.assertIn("--same-host", result.stderr)

    def test_rejects_invalid_tolerances(self):
        for tolerance in ("-1", "Infinity", "NaN"):
            with self.subTest(tolerance=tolerance):
                result = self.run_cli(artifact(), artifact(), tolerance)
                self.assertEqual((result.returncode, result.stdout), (1, ""))

    def test_rejects_malformed_and_oversize_inputs(self):
        for raw in (b"incomplete {", b" " * (COMPARATOR.MAX_BYTES + 1), b"\xff",
                    b'{"scope":"non_collecting_cli","scope":"non_collecting_cli"}'):
            with self.subTest(raw=raw[:32]):
                self.baseline.write_bytes(raw)
                with self.assertRaises(ValueError):
                    COMPARATOR.load_artifact(self.baseline)

    def test_rejects_incompatible_statistics_and_schema(self):
        valid = artifact()
        invalid = [artifact(2, 1), artifact(0, 1, 1), artifact(True),
                   artifact(float("nan")), artifact(float("inf")), artifact(-1), artifact(samples=26)]
        for field, value in (("schema_version", True), ("scope", "scan"), ("scope", None),
                             ("extra", "ignored?")):
            item = copy.deepcopy(valid)
            item[field] = value
            invalid.append(item)
        different_counts = copy.deepcopy(valid)
        different_counts["cases"]["quick_plan"]["samples"] = 5
        invalid.append(different_counts)
        extra_case = copy.deepcopy(valid)
        extra_case["cases"]["scan"] = extra_case["cases"]["quick_plan"]
        invalid.append(extra_case)
        for data in invalid:
            with self.subTest(data=data):
                self.baseline.write_text(json.dumps(data), encoding="utf-8")
                with self.assertRaises(ValueError):
                    COMPARATOR.load_artifact(self.baseline)


if __name__ == "__main__":
    unittest.main()
