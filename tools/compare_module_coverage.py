"""Compare two EMI module coverage CSVs; does not establish machine identity or drift."""

import argparse
import csv
import io
import json
from pathlib import Path
import sys

# Keep the accepted projection aligned with export_module_coverage.py (EMI 0.1.0).
HEADER = ["module_id", "status"]
MODULE_IDS = frozenset(f"{number:02d}" for number in range(1, 41))
STATUSES = frozenset(
    ("Success", "Partial", "Skipped", "NotSupported", "AccessDenied", "Failed", "Cancelled")
)
MAX_CSV_BYTES = 4096


def read_coverage(path):
    if not path.is_file():
        raise ValueError
    with path.open("rb") as source:
        payload = source.read(MAX_CSV_BYTES + 1)
    if len(payload) > MAX_CSV_BYTES:
        raise ValueError
    reader = csv.reader(io.StringIO(payload.decode("utf-8"), newline=""), strict=True)
    if next(reader, None) != HEADER:
        raise ValueError
    rows = {}
    for row in reader:
        if len(row) != 2:
            raise ValueError
        module_id, status = row
        if module_id not in MODULE_IDS or status not in STATUSES or module_id in rows:
            raise ValueError
        rows[module_id] = status
    return rows


def compare(baseline, current):
    return {
        "status_changes": [
            {"module_id": module_id, "baseline": baseline[module_id], "current": current[module_id]}
            for module_id in sorted(baseline.keys() & current.keys())
            if baseline[module_id] != current[module_id]
        ],
        "only_in_baseline": [
            {"module_id": module_id, "status": baseline[module_id]}
            for module_id in sorted(baseline.keys() - current.keys())
        ],
        "only_in_current": [
            {"module_id": module_id, "status": current[module_id]}
            for module_id in sorted(current.keys() - baseline.keys())
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path, help="Local baseline module coverage CSV")
    parser.add_argument("current", type=Path, help="Local current module coverage CSV")
    args = parser.parse_args()
    inputs = []
    for label, path in (("baseline", args.baseline), ("current", args.current)):
        try:
            inputs.append(read_coverage(path))
        except (OSError, ValueError, csv.Error):
            print(f"Coverage comparison failed: invalid {label} CSV.", file=sys.stderr)
            return 2
    print(json.dumps(compare(*inputs), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
