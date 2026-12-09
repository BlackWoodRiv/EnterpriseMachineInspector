"""Write an inert candidate acceptance template with every scenario NotRun."""

import argparse
import json
import sys

from validate_acceptance_record import ARTIFACT_SHA256, CANDIDATE_SHA, SCENARIOS, require_digest


def create_record(candidate_sha, artifact_sha256):
    require_digest(candidate_sha, CANDIDATE_SHA)
    require_digest(artifact_sha256, ARTIFACT_SHA256)
    return {
        "schema_version": 1,
        "candidate_sha": candidate_sha,
        "artifact_sha256": artifact_sha256,
        "scenarios": [{"id": scenario, "outcome": "NotRun"} for scenario in sorted(SCENARIOS)],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     epilog="The template does not run tests, verify digests, or approve release.")
    parser.add_argument("--candidate-sha", required=True, help="Full expected lowercase Git commit SHA")
    parser.add_argument("--artifact-sha256", required=True, help="Full expected lowercase artifact SHA-256")
    args = parser.parse_args()
    try:
        record = create_record(args.candidate_sha, args.artifact_sha256)
    except ValueError:
        print("Invalid candidate or artifact digest.", file=sys.stderr)
        return 2
    print(json.dumps(record, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
