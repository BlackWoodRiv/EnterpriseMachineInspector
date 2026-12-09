"""Compare outcome coverage for two independently bound local UAT records.

Read one JSON object with baseline and current records on stdin. The output
contains only counts; it does not establish candidate equivalence, prove that
tests were performed, or approve a release. Exit 0 means the pair was accepted
as valid input, including records with failed or unrun cases.
"""

import argparse
import json
import sys

from export_dependency_inventory import check_object, reject_constant, unique_object
from validate_acceptance_record import MAX_RECORD_BYTES, OUTCOMES, SCENARIOS, count_outcomes

MAX_PAIR_BYTES = 2 * MAX_RECORD_BYTES + 1024


def compare_coverage(document, baseline_digests, current_digests):
    check_object(document, ("baseline", "current"))
    baseline, current = document["baseline"], document["current"]
    baseline_counts = count_outcomes(baseline, *baseline_digests)
    current_counts = count_outcomes(current, *current_digests)
    before = {row["id"]: OUTCOMES[row["outcome"]] for row in baseline["scenarios"]}
    after = {row["id"]: OUTCOMES[row["outcome"]] for row in current["scenarios"]}
    transitions = {source: dict.fromkeys(OUTCOMES.values(), 0) for source in OUTCOMES.values()}
    for scenario_id in SCENARIOS:
        transitions[before[scenario_id]][after[scenario_id]] += 1
    return {"baseline": baseline_counts, "current": current_counts, "transitions": transitions}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for side in ("baseline", "current"):
        parser.add_argument(f"--{side}-candidate-sha", required=True, help=f"Expected full {side} Git commit SHA")
        parser.add_argument(f"--{side}-artifact-sha256", required=True, help=f"Expected full {side} artifact SHA-256")
    args = parser.parse_args()
    try:
        raw = sys.stdin.buffer.read(MAX_PAIR_BYTES + 1)
        if len(raw) > MAX_PAIR_BYTES:
            raise ValueError("Acceptance pair size limit exceeded")
        document = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_object, parse_constant=reject_constant)
        result = compare_coverage(document, (args.baseline_candidate_sha, args.baseline_artifact_sha256),
                                  (args.current_candidate_sha, args.current_artifact_sha256))
    except (OSError, ValueError, RecursionError):
        print("Invalid, unsupported, or mismatched acceptance record pair.", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
