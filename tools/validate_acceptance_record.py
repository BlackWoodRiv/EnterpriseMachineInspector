"""Count explicit UAT outcomes in a local acceptance record provided on stdin.

Exit 0: all five execution outcomes are recorded as Pass or Fail.
Exit 1: a valid record contains Blocked or NotRun outcomes.
Exit 2: the record is invalid or does not match the two expected digests.
A complete record, even all-Pass, is not approval or proof tests were performed.
"""

import argparse
from collections import Counter
import json
import re
import sys

from export_dependency_inventory import check_object, reject_constant, unique_object

MAX_RECORD_BYTES = 16 * 1024
CANDIDATE_SHA = re.compile(r"[0-9a-f]{40}")
ARTIFACT_SHA256 = re.compile(r"[0-9a-f]{64}")
SCENARIOS = frozenset(f"UAT-{index:02d}" for index in range(1, 6))
OUTCOMES = {"Pass": "pass", "Fail": "fail", "Blocked": "blocked", "NotRun": "not_run"}


def require_digest(value, pattern):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError("Expected a complete lowercase hexadecimal digest")


def count_outcomes(record, candidate_sha, artifact_sha256):
    require_digest(candidate_sha, CANDIDATE_SHA)
    require_digest(artifact_sha256, ARTIFACT_SHA256)
    check_object(record, ("schema_version", "candidate_sha", "artifact_sha256", "scenarios"))
    if type(record["schema_version"]) is not int or record["schema_version"] != 1:
        raise ValueError("Invalid acceptance record version")
    require_digest(record["candidate_sha"], CANDIDATE_SHA)
    require_digest(record["artifact_sha256"], ARTIFACT_SHA256)
    if record["candidate_sha"] != candidate_sha or record["artifact_sha256"] != artifact_sha256:
        raise ValueError("Candidate or artifact digest mismatch")
    rows = record["scenarios"]
    if not isinstance(rows, list) or len(rows) != len(SCENARIOS):
        raise ValueError("Every acceptance scenario requires an explicit outcome")

    seen = set()
    outcomes = Counter()
    for row in rows:
        check_object(row, ("id", "outcome"))
        scenario, outcome = row["id"], row["outcome"]
        if not isinstance(scenario, str) or scenario not in SCENARIOS or scenario in seen:
            raise ValueError("Unknown or duplicate acceptance scenario")
        if not isinstance(outcome, str) or outcome not in OUTCOMES:
            raise ValueError("Invalid scenario outcome")
        seen.add(scenario)
        outcomes[outcome] += 1
    return {"total": len(rows), **{field: outcomes[outcome] for outcome, field in OUTCOMES.items()}}


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--candidate-sha", required=True, help="Expected full Git commit SHA")
    parser.add_argument("--artifact-sha256", required=True, help="Expected full candidate artifact SHA-256")
    args = parser.parse_args()
    try:
        raw = sys.stdin.buffer.read(MAX_RECORD_BYTES + 1)
        if len(raw) > MAX_RECORD_BYTES:
            raise ValueError("Acceptance record size limit exceeded")
        record = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_object, parse_constant=reject_constant)
        counts = count_outcomes(record, args.candidate_sha, args.artifact_sha256)
    except (OSError, ValueError, RecursionError):
        print("Invalid, unsupported, or mismatched acceptance record.", file=sys.stderr)
        return 2
    print(json.dumps(counts, indent=2))
    return 1 if counts["blocked"] or counts["not_run"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
