import json
from pathlib import Path
import subprocess
import sys
import unittest

TOOL = Path(__file__).resolve().parents[1] / "tools" / "validate_acceptance_record.py"
CANDIDATE = "1" * 40
ARTIFACT = "e" * 64


def record(*outcomes):
    return {"schema_version": 1, "candidate_sha": CANDIDATE, "artifact_sha256": ARTIFACT,
            "scenarios": [{"id": f"UAT-{i:02d}", "outcome": outcome}
                          for i, outcome in enumerate(outcomes, 1)]}


class AcceptanceRecordTests(unittest.TestCase):
    def cli(self, document, candidate=CANDIDATE, artifact=ARTIFACT):
        raw = document if isinstance(document, bytes) else json.dumps(document).encode()
        return subprocess.run(
            [sys.executable, str(TOOL), "--candidate-sha", candidate, "--artifact-sha256", artifact],
            input=raw, capture_output=True, check=False,
        )

    def assert_rejected(self, document, **options):
        result = self.cli(document, **options)
        self.assertEqual(result.returncode, 2)
        self.assertFalse(result.stdout)
        self.assertEqual(result.stderr.splitlines(), [b"Invalid, unsupported, or mismatched acceptance record."])

    def test_complete_record_is_not_an_approval(self):
        for outcomes, passed, failed in ((["Pass"] * 5, 5, 0), (["Pass"] * 4 + ["Fail"], 4, 1)):
            with self.subTest(outcomes=outcomes):
                result = self.cli(record(*outcomes))
                self.assertEqual(result.returncode, 0)
                self.assertFalse(result.stderr)
                self.assertEqual(json.loads(result.stdout),
                                 {"total": 5, "pass": passed, "fail": failed, "blocked": 0, "not_run": 0})
                for token in (CANDIDATE, ARTIFACT, "UAT-01", "approval", "accepted"):
                    self.assertNotIn(token.encode(), result.stdout)

    def test_incomplete_is_distinct_from_malformed_and_order_independent(self):
        source = record("Pass", "Fail", "NotRun", "Blocked", "NotRun")
        result = self.cli(source)
        self.assertEqual(result.returncode, 1)
        self.assertFalse(result.stderr)
        self.assertEqual(json.loads(result.stdout),
                         {"total": 5, "pass": 1, "fail": 1, "blocked": 1, "not_run": 2})
        source["scenarios"].reverse()
        self.assertEqual(self.cli(source).stdout, result.stdout)

    def test_expected_and_embedded_digests_must_match_exactly(self):
        source = record(*(["Pass"] * 5))
        self.assert_rejected(source, candidate="2" * 40)
        self.assert_rejected(source, artifact="f" * 64)
        self.assert_rejected(source, candidate=CANDIDATE[:12])
        self.assert_rejected(source, artifact=ARTIFACT.upper())
        self.assert_rejected(dict(source, candidate_sha=CANDIDATE[:39]))
        self.assert_rejected(dict(source, artifact_sha256="q" * 64))

    def test_requires_five_explicit_known_unique_scenarios_and_outcomes(self):
        self.assert_rejected(record(*(["Pass"] * 4)))
        self.assert_rejected(record(*(["Pass"] * 6)))
        for replacement in ({"id": "UAT-01", "outcome": "Pass"}, {"id": "UAT-99", "outcome": "Pass"},
                            {"id": "UAT-05", "outcome": "Not run"}, {"id": "UAT-05", "outcome": None},
                            {"id": "UAT-05", "outcome": "Pass", "path": "private-path"}):
            with self.subTest(replacement=replacement):
                source = record(*(["Pass"] * 5))
                source["scenarios"][-1] = replacement
                self.assert_rejected(source)

    def test_rejects_unknown_fields_versions_and_malformed_json(self):
        source = record(*(["Pass"] * 5))
        for bad in (dict(source, approval="private-approval"), dict(source, schema_version=True),
                    dict(source, schema_version=2), [], b'{"a":1,"a":2}', b'{"a":NaN}', b"\xff", b"{"):
            with self.subTest(bad=bad):
                self.assert_rejected(bad)

    def test_rejects_oversized_record(self):
        self.assert_rejected(b" " * (16 * 1024 + 1))


if __name__ == "__main__":
    unittest.main()
