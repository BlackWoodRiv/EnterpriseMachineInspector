"""Compare two same-host EMI startup timing artifacts (Python 3.9+)."""
import argparse
from decimal import Decimal, InvalidOperation
import json
import math
from pathlib import Path
import sys

MAX_BYTES = 16 * 1024
CASES = ("modules", "quick_plan")
STATS = ("median_ms", "p95_nearest_rank_ms")
REGRESSION_EXIT = 3


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON member")
        result[key] = value
    return result


def numeric(value):
    if (type(value) not in (int, Decimal)
            or (isinstance(value, Decimal) and not value.is_finite())
            or value < 0):
        raise ValueError("Timing and tolerance values must be finite and nonnegative")
    try:
        if math.isfinite(value):
            return Decimal(value)
    except OverflowError:
        pass
    raise ValueError("Timing and tolerance values must be finite and nonnegative")


def shape(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ValueError("Unexpected startup timing fields")
    return value


def load_artifact(path):
    if not path.is_file():
        raise ValueError("Expected a regular timing artifact file")
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("Timing artifact exceeds the input size limit")
    try:
        content = json.loads(raw.decode("utf-8"), parse_float=Decimal, parse_constant=Decimal,
                             object_pairs_hook=unique_object)
    except (UnicodeError, RecursionError, InvalidOperation) as error:
        raise ValueError("Malformed startup timing JSON") from error
    data = shape(content, ("schema_version", "scope", "cases"))
    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise ValueError("Unsupported startup timing schema version")
    if data["scope"] != "non_collecting_cli":
        raise ValueError("Unsupported startup timing scope")
    cases = shape(data["cases"], CASES)
    result = {}
    for name in CASES:
        case = shape(cases[name], ("samples", *STATS))
        count = case["samples"]
        if type(count) is not int or not 1 <= count <= 25:
            raise ValueError("Startup timing sample counts must be integers from 1 to 25")
        duration = {stat: numeric(case[stat]) for stat in STATS}
        median, p95 = (duration[stat] for stat in STATS)
        if p95 < median or (count == 1 and p95 != median):
            raise ValueError("Inconsistent startup timing statistics")
        result[name] = {"samples": count, **duration}
    if result[CASES[0]]["samples"] != result[CASES[1]]["samples"]:
        raise ValueError("Startup timing sample counts differ between commands")
    return result


def compare(baseline, candidate, tolerance):
    tolerance = numeric(tolerance)
    cases = {}
    for case in CASES:
        old, new = baseline[case], candidate[case]
        if old["samples"] != new["samples"]:
            raise ValueError("Baseline and candidate sample counts must match")
        output = {"samples": old["samples"]}
        for stat in STATS:
            delta = new[stat] - old[stat]
            output[stat] = {
                "baseline_ms": float(old[stat]), "candidate_ms": float(new[stat]),
                "delta_ms": float(delta), "regression": delta > tolerance,
            }
        cases[case] = output
    return {
        "schema_version": 1,
        "scope": "non_collecting_cli",
        "comparison_basis": "caller_asserted_same_host_and_conditions",
        "tolerance_ms": float(tolerance),
        "regression": any(case[stat]["regression"] for case in cases.values() for stat in STATS),
        "cases": cases,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, epilog=(
        "Exit codes: 0 no regression, 1 unreadable/incompatible artifact or tolerance, "
        "2 invalid command usage, 3 regression beyond tolerance."))
    parser.add_argument("--baseline", required=True, type=Path)
    parser.add_argument("--candidate", required=True, type=Path)
    parser.add_argument("--tolerance-ms", required=True, type=Decimal)
    parser.add_argument("--same-host", required=True, action="store_true",
                        help="Confirm matching host and measurement conditions; not verified by this tool")
    try:
        args = parser.parse_args()
        result = compare(load_artifact(args.baseline), load_artifact(args.candidate), args.tolerance_ms)
    except (OSError, InvalidOperation):
        print("Could not read the timing artifacts or parse the tolerance.", file=sys.stderr)
        return 1
    except json.JSONDecodeError:
        print("Malformed startup timing JSON.", file=sys.stderr)
        return 1
    except ValueError as error:
        print(str(error), file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, allow_nan=False))
    return REGRESSION_EXIT if result["regression"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
