import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "tools" / "export_module_coverage.py"
SENTINEL = "DO_NOT_EXPORT"


def run_metadata(module_id, status):
    return {
        "collector": {"id": module_id, "name": SENTINEL},
        "result": {"status": status, "observations": [{"source": SENTINEL, "value": SENTINEL}]},
    }


class ExportCoverageTests(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.path = Path(fixture.name) / f"{SENTINEL}.json"

    def invoke(self, payload):
        if not isinstance(payload, bytes):
            payload = json.dumps(payload).encode()
        self.path.write_bytes(payload)
        return subprocess.run(
            [sys.executable, str(SCRIPT), str(self.path)],
            capture_output=True,
            text=True,
            timeout=10,
        )

    def assert_rejected(self, payload):
        result = self.invoke(payload)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("Coverage export failed", result.stderr)
        self.assertNotIn(SENTINEL, result.stderr)

    def test_orders_rows_and_excludes_all_other_fields(self):
        result = self.invoke({
            "schemaVersion": "0.1.0",
            "machineId": SENTINEL,
            "runs": [run_metadata("40", "AccessDenied"), run_metadata("02", "Partial")],
        })
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "module_id,status\n02,Partial\n40,AccessDenied\n")
        self.assertEqual(result.stderr, "")

    def test_empty_runs_yields_header(self):
        result = self.invoke({"schemaVersion": "0.1.0", "runs": []})
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "module_id,status\n")

    def test_invalid_module_id_or_status_yields_no_partial_output(self):
        for module_id, status in (("00", "Success"), ("41", "Success"), (2, "Success"),
                                  ("03", SENTINEL), ("03", []), ("03\n", "Success")):
            with self.subTest(module_id=module_id, status=status):
                self.assert_rejected({
                    "schemaVersion": "0.1.0",
                    "runs": [run_metadata("01", "Success"), run_metadata(module_id, status)],
                })

    def test_duplicate_module_ids_rejected(self):
        run = run_metadata("01", "Success")
        self.assert_rejected({"schemaVersion": "0.1.0", "runs": [run, run]})

    def test_bad_version_and_invalid_json_rejected(self):
        for payload in ({"schemaVersion": SENTINEL, "runs": []}, {"schemaVersion": "0.1.0"},
                        b'{"runs":', b'{"schemaVersion":"0.1.0","runs":[],"runs":[]}'):
            with self.subTest(payload=payload):
                self.assert_rejected(payload)

    def test_size_limit(self):
        self.assert_rejected(b" " * (16 * 1024 * 1024 + 1))


if __name__ == "__main__":
    unittest.main()
