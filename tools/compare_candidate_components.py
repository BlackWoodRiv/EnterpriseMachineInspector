"""Compare two local, canonical EMI CycloneDX component evidence documents.

Reports package IDs and version sets only. Relationship-only changes are ignored.
This does not compare the candidate binaries, assess trust, or check advisories.
"""

import argparse
import json
from pathlib import Path
import sys

from candidate_checksums import directory_root, safe_names
from export_dependency_inventory import reject_constant, unique_object
from verify_candidate_evidence import MAX_COMPONENT_BYTES, capture_small_entry, verify_component_bytes


def read_inventory(path):
    name, = safe_names([path.name])
    with directory_root(path.parent) as root:
        data = capture_small_entry(root, name, MAX_COMPONENT_BYTES)
    document = json.loads(data.decode("utf-8-sig"), object_pairs_hook=unique_object,
                          parse_constant=reject_constant)
    try:
        version = document["metadata"]["component"]["version"]
    except (TypeError, KeyError) as error:
        raise ValueError("Missing candidate component version") from error

    # Compare only the same captured bytes that passed canonical format validation.
    verify_component_bytes(data, version)
    versions_by_id = {}
    for component in document["components"]:
        versions_by_id.setdefault(component["name"], set()).add(component["version"])
    return version, versions_by_id


def compare(baseline, current):
    baseline_version, before = baseline
    current_version, after = current
    return {
        "baseline_candidate_version": baseline_version,
        "current_candidate_version": current_version,
        "scope": "component-evidence-package-version-sets-only",
        "added": [{"id": name, "versions": sorted(after[name])} for name in sorted(after.keys() - before.keys())],
        "removed": [{"id": name, "versions": sorted(before[name])} for name in sorted(before.keys() - after.keys())],
        "changed_versions": [
            {"id": name, "before": sorted(before[name]), "after": sorted(after[name]),
             "added": sorted(after[name] - before[name]), "removed": sorted(before[name] - after[name])}
            for name in sorted(before.keys() & after.keys()) if before[name] != after[name]
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True, help="Local baseline component evidence JSON")
    parser.add_argument("--current", type=Path, required=True, help="Local current component evidence JSON")
    args = parser.parse_args()
    try:
        result = compare(read_inventory(args.baseline), read_inventory(args.current))
    except (OSError, ValueError, RecursionError):
        print("Invalid, unsupported, or inaccessible candidate component evidence.", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
