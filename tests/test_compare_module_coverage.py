import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "tools" / "compare_module_coverage.py"
HEADER = b"module_id,status\n"
EMPTY = {"status_changes": [], "only_in_baseline": [], "only_in_current": []}


class CompareModuleCoverageTests(unittest.TestCase):
    def invoke(self, baseline, current):
        with tempfile.TemporaryDirectory() as directory:
            paths = [Path(directory) / "BASELINE_SENTINEL.csv",
                     Path(directory) / "CURRENT_SENTINEL.csv"]
            for path, content in zip(paths, (baseline, current)):
                if content is not None:
                    path.write_bytes(content)
            return subprocess.run(
                [sys.executable, str(SCRIPT), *(str(path) for path in paths)],
                capture_output=True,
                text=True,
                timeout=10,
            )

    def assert_comparison(self, baseline, current, expected):
        result = self.invoke(baseline, current)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, "")
        self.assertEqual(json.loads(result.stdout), expected)

    def test_equal_with_different_input_order_and_line_endings(self):
        self.assert_comparison(HEADER + b"04,Failed\n01,Skipped\n",
                               b"module_id,status\r\n01,Skipped\r\n04,Failed\r\n", EMPTY)

    def test_empty_reports_are_equal(self):
        self.assert_comparison(HEADER, HEADER, EMPTY)

    def test_change_is_distinct_from_absence_and_results_are_sorted(self):
        self.assert_comparison(
            HEADER + b"40,Failed\n11,Success\n03,Cancelled\n01,Skipped\n",
            HEADER + b"20,NotSupported\n40,AccessDenied\n11,Success\n01,Partial\n",
            {
                "status_changes": [
                    {"module_id": "01", "baseline": "Skipped", "current": "Partial"},
                    {"module_id": "40", "baseline": "Failed", "current": "AccessDenied"},
                ],
                "only_in_baseline": [{"module_id": "03", "status": "Cancelled"}],
                "only_in_current": [{"module_id": "20", "status": "NotSupported"}],
            },
        )

    def test_invalid_inputs_produce_no_output_or_input_details(self):
        invalid = (
            None, b"", b"status,module_id\n", HEADER + b"00,Success\n",
            HEADER + b"01,VALUE_SENTINEL\n", HEADER + b"01,Success,VALUE_SENTINEL\n",
            HEADER + b"01,Success\n01,Success\n", HEADER + b'01,"Success\n',
            HEADER + b"\xff", HEADER + b" " * 4096,
        )
        for payload in invalid:
            with self.subTest(payload=repr(payload)[:80]):
                result = self.invoke(HEADER, payload)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertEqual(result.stderr, "Coverage comparison failed: invalid current CSV.\n")

    def test_invalid_baseline_is_distinguished_without_echoing_path(self):
        result = self.invoke(None, HEADER)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "Coverage comparison failed: invalid baseline CSV.\n")


if __name__ == "__main__":
    unittest.main()
