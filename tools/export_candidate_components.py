"""Write CycloneDX 1.6 component evidence from normalized NuGet inventory on stdin.

This is a projection of supplied package-list evidence, not a confirmed
binary SBOM, dependency graph, completeness claim, or signed attestation.
Version 2 accepts independently supplied per-package license coverage; version 1
remains compatible and does not invent license evidence.
"""

import argparse
import json
import re
import sys

from export_dependency_inventory import (
    MAX_INPUT_BYTES, MAX_PACKAGE_ENTRIES, check_object, package_identity,
    reject_constant, unique_object,
)

ROOT_COMPONENT = "emi:candidate"
IDENTIFIER = r"[0-9A-Za-z-]+"
CANDIDATE_VERSION = re.compile(
    r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    rf"(?:-(?P<prerelease>{IDENTIFIER}(?:\.{IDENTIFIER})*))?"
    rf"(?:\+{IDENTIFIER}(?:\.{IDENTIFIER})*)?"
)
RELATIONSHIPS = {"direct", "transitive"}
# Deliberately bounded SPDX ID subset. Other expressions and identifiers
# must be represented as unsupported, not silently mapped to a license.
SUPPORTED_LICENSE_IDS = frozenset({
    "0BSD", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "BSL-1.0",
    "CC0-1.0", "EPL-2.0", "GPL-2.0-only", "GPL-2.0-or-later",
    "GPL-3.0-only", "GPL-3.0-or-later", "ISC", "LGPL-2.1-only",
    "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later",
    "MIT", "MPL-2.0", "Unlicense", "Zlib",
})
LICENSE_STATES = frozenset({"declared", "missing", "not-collected", "access-denied", "unsupported"})


def apply_license_evidence(component, evidence):
    check_object(evidence, ("status",), ("id",))
    status = evidence["status"]
    if not isinstance(status, str) or status not in LICENSE_STATES:
        raise ValueError("Invalid license coverage")
    if status == "declared":
        license_id = evidence.get("id")
        if not isinstance(license_id, str) or license_id not in SUPPORTED_LICENSE_IDS:
            raise ValueError("Unsupported declared license identifier")
        component["licenses"] = [{"license": {"id": license_id}}]
    elif "id" in evidence:
        raise ValueError("License ID conflicts with coverage status")
    component["properties"].extend([
        {"name": "emi:license:coverage", "value": status},
        {"name": "emi:license:source", "value": "supplied-declaration;not-verified"},
    ])
    return status


def require_candidate_version(version):
    if not isinstance(version, str) or not 1 <= len(version) <= 128:
        raise ValueError("Invalid candidate version")
    match = CANDIDATE_VERSION.fullmatch(version)
    if not match:
        raise ValueError("Invalid candidate version")
    if any(part.isdigit() and len(part) > 1 and part.startswith("0")
           for part in (match["prerelease"] or "").split(".")):
        raise ValueError("Invalid numeric prerelease identifier")


def component_evidence(inventory, candidate_version):
    require_candidate_version(candidate_version)
    check_object(inventory, ("schema_version", "packages"))
    schema = inventory["schema_version"]
    if type(schema) is not int or schema not in (1, 2):
        raise ValueError("Unsupported inventory version")
    packages = inventory["packages"]
    if not isinstance(packages, list) or len(packages) > MAX_PACKAGE_ENTRIES:
        raise ValueError("Invalid inventory size")

    components = {}
    license_counts = dict.fromkeys(sorted(LICENSE_STATES), 0)
    for package in packages:
        required = ("id", "version", "relationships")
        if schema == 2:
            required += ("license",)
        check_object(package, required)
        package_id, version = package_identity({
            "id": package["id"], "resolvedVersion": package["version"],
        })
        if (package_id, version) != (package["id"], package["version"]):
            raise ValueError("Expected normalized NuGet package ID and version")
        relationships = package["relationships"]
        if (not isinstance(relationships, list) or not 1 <= len(relationships) <= 2 or
                any(not isinstance(relationship, str) or relationship not in RELATIONSHIPS
                    for relationship in relationships) or len(set(relationships)) != len(relationships)):
            raise ValueError("Invalid relationships")
        # Validated ASCII names and normalized versions contain only URL-unreserved symbols.
        purl = f"pkg:nuget/{package_id}@{version}"
        if purl in components:
            raise ValueError("Duplicate package identity")
        components[purl] = {
            "type": "library", "name": package_id, "version": version,
            "bom-ref": purl, "purl": purl,
            "properties": [{"name": "emi:nuget:relationship", "value": ",".join(sorted(relationships))}],
        }
        if schema == 2:
            component = components[purl]
            component["properties"].append({
                "name": "emi:nuget:relationship-source",
                "value": "supplied-aggregate-package-labels;edges-not-established",
            })
            status = apply_license_evidence(component, package["license"])
            license_counts[status] += 1

    # CycloneDX v1.6: https://cyclonedx.org/docs/1.6/json/
    # No dependency edges can be inferred from aggregate direct/transitive labels.
    result = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {"type": "application", "name": "EnterpriseMachineInspector",
                          "version": candidate_version, "bom-ref": ROOT_COMPONENT},
            "properties": [
                {"name": "emi:evidence:source", "value": "supplied-normalized-nuget-inventory"},
                {"name": "emi:evidence:scope", "value": "component-list-only;binary-not-verified"},
            ],
        },
        "components": [components[purl] for purl in sorted(components)],
        "compositions": [{"aggregate": "unknown", "assemblies": [ROOT_COMPONENT]}],
    }
    if schema == 2:
        result["metadata"]["properties"].extend(
            {"name": f"emi:license:{status}-count", "value": str(count)}
            for status, count in license_counts.items()
        )
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-version", required=True, help="Explicit candidate SemVer")
    args = parser.parse_args()
    try:
        require_candidate_version(args.candidate_version)
        raw = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
        if len(raw) > MAX_INPUT_BYTES:
            raise ValueError("Inventory byte limit exceeded")
        inventory = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_object,
                               parse_constant=reject_constant)
        result = component_evidence(inventory, args.candidate_version)
    except (OSError, ValueError, RecursionError):
        print("Invalid candidate version or invalid, unsupported, or oversized inventory.", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
