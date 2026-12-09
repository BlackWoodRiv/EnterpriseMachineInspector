import json
from pathlib import Path
import subprocess
import sys
import unittest

TOOL = Path(__file__).resolve().parents[1] / "tools" / "compare_acceptance_coverage.py"
BASELINE_DIGESTS = ("a" * 40, "1" * 64)
CURRENT_DIGESTS = ("b" * 40, "2" * 64)
FIELDS = ("pass", "fail", "blocked", "not_run")


def record(digests, outcomes):
    return {"schema_version": 1, "candidate_sha": digests[0], "artifact_sha256": digests[1],
            "scenarios": [{"id": f"UAT-{i:02d}", "outcome": outcome}
                          for i, outcome in enumerate(outcomes, 1)]}


def pair(before=None, after=None):
    if before is None:
        before = ("Pass", "Fail", "NotRun", "Blocked", "NotRun")
    if after is None:
        after = ("Fail", "Pass", "Pass", "Blocked", "NotRun")
    return {"baseline": record(BASELINE_DIGESTS, before), "current": record(CURRENT_DIGESTS, after)}


class AcceptanceCoverageComparisonTests(unittest.TestCase):
    def cli(self, document, baseline=BASELINE_DIGESTS, current=CURRENT_DIGESTS):
        raw = document if isinstance(document, bytes) else json.dumps(document).encode()
        return subprocess.run(
            [sys.executable, str(TOOL), "--baseline-candidate-sha", baseline[0],
             "--baseline-artifact-sha256", baseline[1], "--current-candidate-sha", current[0],
             "--current-artifact-sha256", current[1]],
            input=raw, capture_output=True, check=False,
        )

    def assert_rejected(self, document, **options):
        result = self.cli(document, **options)
        self.assertEqual(result.returncode, 2)
        self.assertFalse(result.stdout)
        self.assertEqual(result.stderr.splitlines(),
                         [b"Invalid, unsupported, or mismatched acceptance record pair."])

    def test_exact_counts_and_transitions(self):
        result = self.cli(pair())
        self.assertEqual(result.returncode, 0)
        self.assertFalse(result.stderr)
        transitions = {source: dict.fromkeys(FIELDS, 0) for source in FIELDS}
        for source, target in (("pass", "fail"), ("fail", "pass"), ("not_run", "pass"),
                               ("blocked", "blocked"), ("not_run", "not_run")):
            transitions[source][target] += 1
        self.assertEqual(json.loads(result.stdout), {
            "baseline": {"total": 5, "pass": 1, "fail": 1, "blocked": 1, "not_run": 2},
            "current": {"total": 5, "pass": 2, "fail": 1, "blocked": 1, "not_run": 1},
            "transitions": transitions,
        })

    def test_alignment_is_by_scenario_not_order_or_candidate(self):
        document = pair()
        stable = self.cli(document)
        self.assertEqual(stable.returncode, 0)
        document["baseline"]["scenarios"].reverse()
        document["current"]["scenarios"] = document["current"]["scenarios"][2:] + document["current"]["scenarios"][:2]
        self.assertEqual(self.cli(document).stdout, stable.stdout)

    def test_no_digest_scenario_or_approval_output_even_when_all_pass(self):
        result = self.cli(pair(["Pass"] * 5, ["Pass"] * 5))
        self.assertEqual(result.returncode, 0)
        data = json.loads(result.stdout)
        self.assertEqual(set(data), {"baseline", "current", "transitions"})
        self.assertEqual(data["transitions"]["pass"]["pass"], 5)
        for marker in (*BASELINE_DIGESTS, *CURRENT_DIGESTS, "UAT-01", "equivalent", "approved", "verified"):
            self.assertNotIn(marker.encode(), result.stdout)

    def test_each_record_must_match_its_own_expected_digests(self):
        self.assert_rejected(pair(), current=BASELINE_DIGESTS)
        self.assert_rejected(pair(), baseline=CURRENT_DIGESTS)
        self.assert_rejected(pair(), current=(CURRENT_DIGESTS[0], BASELINE_DIGESTS[1]))
        self.assert_rejected(pair(), baseline=(BASELINE_DIGESTS[0][:7], BASELINE_DIGESTS[1]))

    def test_rejects_bad_shapes_fields_and_outcomes(self):
        self.assert_rejected({"baseline": pair()["baseline"]})
        self.assert_rejected(dict(pair(), approval="marker"))
        self.assert_rejected(pair(after=["Pass"] * 4))
        self.assert_rejected(pair(before=["Pass"] * 4 + ["uncertain"]))
        invalid = pair()
        invalid["current"]["scenarios"][-1]["id"] = "UAT-01"
        self.assert_rejected(invalid)
        self.assert_rejected(b'{"baseline":{},"baseline":{},"current":{}}')
        self.assert_rejected(b'{"baseline":NaN,"current":{}}')

    def test_rejects_oversize_and_invalid_utf8(self):
        self.assert_rejected(b" " * (2 * 16 * 1024 + 1024 + 1))
        self.assert_rejected(b"\xff")


if __name__ == "__main__":
    unittest.main()
