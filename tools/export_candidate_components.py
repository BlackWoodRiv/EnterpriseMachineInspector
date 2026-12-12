"""Write CycloneDX 1.6 component evidence from normalized NuGet inventory on stdin.

This is a projection of supplied package-list evidence, not a confirmed
binary SBOM, dependency graph, completeness claim, or signed attestation.
Version 2 accepts independently supplied per-package license coverage; version 3
adds explicitly supplied, bounded graph edges and conflicting-license coverage.
Version 1 remains compatible and does not invent license evidence.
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


MAX_GRAPH_COMPONENTS = 512
MAX_GRAPH_EDGES = 2048
EDGE_SOURCES = frozenset({"declared", "observed", "both"})
LICENSE_SOURCES = frozenset({"package-metadata", "lock-metadata", "supplied-review"})


def reconcile_license_sources(component, records):
    """Compare supplied source records without asserting legal or runtime truth."""
    if not isinstance(records, list) or not 1 <= len(records) <= len(LICENSE_SOURCES):
        raise ValueError("Invalid license source count")
    indexed = {}
    ids = set()
    states = set()
    for record in records:
        check_object(record, ("source", "status"), ("id",))
        source, status = record["source"], record["status"]
        if (not isinstance(source, str) or source not in LICENSE_SOURCES or source in indexed or
                not isinstance(status, str) or status not in LICENSE_STATES):
            raise ValueError("Invalid or duplicate license source")
        identifier = record.get("id")
        if status == "declared":
            if not isinstance(identifier, str) or identifier not in SUPPORTED_LICENSE_IDS:
                raise ValueError("Invalid license source ID")
            ids.add(identifier)
        elif "id" in record:
            raise ValueError("License ID contradicts source coverage")
        indexed[source] = (status, identifier)
        states.add(status)
    if len(ids) > 1:
        resolved = {"status": "conflicting"}
    elif ids:
        resolved = {"status": "declared", "id": next(iter(ids))}
    elif "unsupported" in states:
        resolved = {"status": "unsupported"}
    elif "access-denied" in states:
        resolved = {"status": "access-denied"}
    elif states == {"missing"}:
        resolved = {"status": "missing"}
    else:
        resolved = {"status": "not-collected"}
    status = apply_license_evidence(component, resolved, allow_conflict=True)
    component["properties"][-1]["value"] = "reconciled-supplied-sources;not-verified"
    for source, (coverage, identifier) in sorted(indexed.items()):
        component["properties"].append({
            "name": "emi:license:source-record",
            "value": "|".join((source, coverage, identifier or "")),
        })
    return status


def apply_license_evidence(component, evidence, allow_conflict=False):
    check_object(evidence, ("status",), ("id",))
    status = evidence["status"]
    if not isinstance(status, str) or (status not in LICENSE_STATES and
                                       not (allow_conflict and status == "conflicting")):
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
    check_object(inventory, ("schema_version", "packages"), ("edges",))
    schema = inventory["schema_version"]
    if type(schema) is not int or schema not in (1, 2, 3):
        raise ValueError("Unsupported inventory version")
    if ("edges" in inventory) != (schema == 3):
        raise ValueError("Explicit graph edges require inventory profile 3")
    packages = inventory["packages"]
    limit = MAX_GRAPH_COMPONENTS if schema == 3 else MAX_PACKAGE_ENTRIES
    if not isinstance(packages, list) or len(packages) > limit:
        raise ValueError("Invalid inventory size")

    components = {}
    states = LICENSE_STATES | {"conflicting"} if schema == 3 else LICENSE_STATES
    license_counts = dict.fromkeys(sorted(states), 0)
    for package in packages:
        required = ("id", "version", "relationships")
        if schema == 3:
            check_object(package, required, ("license", "license_sources"))
            if ("license" in package) == ("license_sources" in package):
                raise ValueError("Expected exactly one license evidence representation")
        else:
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
        if schema >= 2:
            component = components[purl]
            component["properties"].append({
                "name": "emi:nuget:relationship-source",
                "value": "supplied-aggregate-package-labels;edges-not-established",
            })
            if schema == 3 and "license_sources" in package:
                status = reconcile_license_sources(component, package["license_sources"])
            else:
                status = apply_license_evidence(component, package["license"], allow_conflict=schema == 3)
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
    if schema >= 2:
        result["metadata"]["properties"].extend(
            {"name": f"emi:license:{status}-count", "value": str(count)}
            for status, count in license_counts.items()
        )
    if schema == 3:
        add_explicit_graph(result, inventory["edges"], components)
    return result


def add_explicit_graph(result, edges, components):
    if not isinstance(edges, list) or len(edges) > MAX_GRAPH_EDGES:
        raise ValueError("Invalid graph size")
    graph = {}
    provenance = {}
    for edge in edges:
        check_object(edge, ("from", "to", "source"))
        parent, child, source = edge["from"], edge["to"], edge["source"]
        if (not all(isinstance(value, str) for value in (parent, child, source)) or
                (parent != ROOT_COMPONENT and parent not in components) or
                child not in components or parent == child or source not in EDGE_SOURCES):
            raise ValueError("Invalid or dangling dependency edge")
        pair = (parent, child)
        if pair in provenance:
            raise ValueError("Duplicate dependency edge")
        provenance[pair] = source
        graph.setdefault(parent, []).append(child)

    properties = result["metadata"]["properties"]
    properties[1]["value"] = "supplied-partial-graph;binary-not-verified"
    properties.extend([
        {"name": "emi:evidence:profile", "value": "3"},
        {"name": "emi:dependency:coverage", "value": "supplied-only;absence-unknown"},
        {"name": "emi:dependency:edge-count", "value": str(len(provenance))},
    ])
    for (parent, child), source in sorted(provenance.items()):
        properties.append({"name": "emi:dependency:edge", "value": "|".join((source, parent, child))})
    # Omit unknown leaf relationships, rather than asserting an empty dependency list.
    result["dependencies"] = [
        {"ref": parent, "dependsOn": sorted(children)}
        for parent, children in sorted(graph.items())
    ]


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
