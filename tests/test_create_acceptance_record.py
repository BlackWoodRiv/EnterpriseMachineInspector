import json
from pathlib import Path
import subprocess
import sys
import unittest

TOOLS = Path(__file__).resolve().parents[1] / "tools"
CANDIDATE = "1" * 40
ARTIFACT = "e" * 64


class CreateAcceptanceRecordTests(unittest.TestCase):
    def cli(self, candidate=CANDIDATE, artifact=ARTIFACT, tool="create_acceptance_record", data=b""):
        return subprocess.run(
            [sys.executable, str(TOOLS / (tool + ".py")), "--candidate-sha", candidate, "--artifact-sha256", artifact],
            input=data, capture_output=True, check=False,
        )

    def test_exact_template_has_no_recorded_or_approved_results(self):
        result = self.cli()
        self.assertEqual(result.returncode, 0)
        self.assertFalse(result.stderr)
        self.assertEqual(json.loads(result.stdout), {
            "schema_version": 1,
            "candidate_sha": CANDIDATE,
            "artifact_sha256": ARTIFACT,
            "scenarios": [{"id": f"UAT-{index:02d}", "outcome": "NotRun"} for index in range(1, 6)],
        })

    def test_deterministic_and_does_not_consume_a_result_from_stdin(self):
        normal = self.cli()
        altered_input = self.cli(data=b'{"scenarios":[{"id":"UAT-01","outcome":"Pass"}],"approval":"fake"}')
        self.assertEqual(normal.returncode, 0)
        self.assertEqual(altered_input.returncode, 0)
        self.assertEqual(normal.stdout, altered_input.stdout)

    def test_template_validates_as_incomplete(self):
        created = self.cli()
        self.assertEqual(created.returncode, 0)
        validation = self.cli(tool="validate_acceptance_record", data=created.stdout)
        self.assertEqual(validation.returncode, 1)
        self.assertFalse(validation.stderr)
        self.assertEqual(json.loads(validation.stdout),
                         {"total": 5, "pass": 0, "fail": 0, "blocked": 0, "not_run": 5})

    def test_template_keeps_explicit_expected_digests(self):
        alternate_commit, alternate_artifact = "a" * 40, "2" * 64
        result = self.cli(candidate=alternate_commit, artifact=alternate_artifact)
        self.assertEqual(result.returncode, 0)
        record = json.loads(result.stdout)
        self.assertEqual((record["candidate_sha"], record["artifact_sha256"]),
                         (alternate_commit, alternate_artifact))

    def test_invalid_or_short_digests_return_only_safe_error(self):
        for candidate, artifact in (
            (CANDIDATE[:12], ARTIFACT), ("A" * 40, ARTIFACT), (CANDIDATE + "\n", ARTIFACT),
            (CANDIDATE, ARTIFACT[:63]), (CANDIDATE, "g" * 64), (CANDIDATE, ARTIFACT.upper()),
        ):
            with self.subTest(candidate=candidate, artifact=artifact):
                result = self.cli(candidate, artifact)
                self.assertEqual(result.returncode, 2)
                self.assertFalse(result.stdout)
                self.assertEqual(result.stderr.splitlines(), [b"Invalid candidate or artifact digest."])


if __name__ == "__main__":
    unittest.main()
