"""Export only module_id and status from an EMI 0.1.0 summary as CSV."""

import argparse
import csv
import io
import json
from pathlib import Path
import sys

MAX_SUMMARY_BYTES = 16 * 1024 * 1024
MODULE_IDS = frozenset(f"{number:02d}" for number in range(1, 41))
STATUSES = frozenset(
    ("Success", "Partial", "Skipped", "NotSupported", "AccessDenied", "Failed", "Cancelled")
)


class InvalidSummary(ValueError):
    """The input is unsuitable for this metadata projection."""


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidSummary("duplicate JSON property")
        result[key] = value
    return result


def reject_constant(_value):
    raise InvalidSummary("invalid JSON numeric constant")


def coverage_csv(path):
    if not path.is_file():
        raise InvalidSummary("input must be a regular file")
    with path.open("rb") as source:
        payload = source.read(MAX_SUMMARY_BYTES + 1)
    if len(payload) > MAX_SUMMARY_BYTES:
        raise InvalidSummary("input exceeds the 16 MiB limit")

    # This is intentionally a projection, not full summary/bundle validation.
    summary = json.loads(
        payload.decode("utf-8-sig"), object_pairs_hook=unique_object, parse_constant=reject_constant
    )
    if not isinstance(summary, dict) or summary.get("schemaVersion") != "0.1.0":
        raise InvalidSummary("expected an EMI summary with schema version 0.1.0")
    runs = summary.get("runs")
    if not isinstance(runs, list) or len(runs) > len(MODULE_IDS):
        raise InvalidSummary("invalid runs list")

    rows = {}
    for run in runs:
        if not isinstance(run, dict):
            raise InvalidSummary("invalid run")
        collector, result = run.get("collector"), run.get("result")
        if not isinstance(collector, dict) or not isinstance(result, dict):
            raise InvalidSummary("invalid run metadata")
        module_id, status = collector.get("id"), result.get("status")
        if not isinstance(module_id, str) or module_id not in MODULE_IDS:
            raise InvalidSummary("invalid module ID")
        if not isinstance(status, str) or status not in STATUSES:
            raise InvalidSummary("invalid run status")
        if module_id in rows:
            raise InvalidSummary("duplicate module ID")
        rows[module_id] = status

    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(("module_id", "status"))
    writer.writerows(sorted(rows.items()))
    return output.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("summary", type=Path, help="Local EMI summary.json or equivalent metadata fixture")
    args = parser.parse_args()
    try:
        output = coverage_csv(args.summary)
    except InvalidSummary as error:
        print(f"Coverage export failed: {error}.", file=sys.stderr)
        return 2
    except (OSError, ValueError, RecursionError):
        print("Coverage export failed: could not read valid summary JSON.", file=sys.stderr)
        return 2
    sys.stdout.write(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
