"""Export a neutral NuGet inventory from existing dotnet package list JSON.

Pipe the version-1 JSON into stdin. This tool performs no restore, network
request, scan, or SBOM generation; it only describes the supplied report.
"""

import argparse
import json
import re
import sys

MAX_INPUT_BYTES = 4 * 1024 * 1024
MAX_PACKAGE_ENTRIES = 25_000
PACKAGE_ID = re.compile(r"[A-Za-z0-9_]+(?:[.-][A-Za-z0-9_]+)*")
IDENTIFIER = r"[0-9A-Za-z-]+"
VERSION = re.compile(
    r"(?P<core>[0-9]+(?:\.[0-9]+){0,3})"
    rf"(?:-(?P<prerelease>{IDENTIFIER}(?:\.{IDENTIFIER})*))?"
    rf"(?:\+{IDENTIFIER}(?:\.{IDENTIFIER})*)?"
)
RELATIONSHIPS = (("topLevelPackages", "direct"), ("transitivePackages", "transitive"))


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError("Invalid JSON number")


def check_object(value, required, optional=()):
    if (not isinstance(value, dict) or not set(required).issubset(value) or
            value.keys() - set(required) - set(optional)):
        raise ValueError("Invalid report object")


def check_array(value):
    if not isinstance(value, list):
        raise ValueError("Expected an array")
    return value


def check_string(value):
    if not isinstance(value, str):
        raise ValueError("Expected a string")


def package_identity(entry):
    package_id, version = entry["id"], entry["resolvedVersion"]
    if not isinstance(package_id, str) or not 1 <= len(package_id) <= 100 or not PACKAGE_ID.fullmatch(package_id):
        raise ValueError("Invalid package ID")
    if not isinstance(version, str) or not 1 <= len(version) <= 128:
        raise ValueError("Invalid resolved version")
    match = VERSION.fullmatch(version)
    if not match:
        raise ValueError("Invalid resolved version")
    numeric = [int(component) for component in match["core"].split(".")]
    if any(component > 2**31 - 1 for component in numeric):
        raise ValueError("Invalid resolved version component")
    numeric += [0] * (3 - len(numeric))
    if len(numeric) == 4 and numeric[3] == 0:
        numeric.pop()
    normalized = ".".join(map(str, numeric))
    if match["prerelease"]:
        parts = match["prerelease"].split(".")
        if any(part.isdigit() and len(part) > 1 and part.startswith("0") for part in parts):
            raise ValueError("Invalid numeric prerelease identifier")
        normalized += "-" + match["prerelease"].lower()
    # NuGet does not use build metadata when resolving package identity.
    return package_id.lower(), normalized


def export_inventory(report):
    # NuGet ListPackageJsonRenderer at 29c661ed66d960147577b3fa93141793c3fc2fe4
    # writes integer version 1 and omits frameworks for projects without results.
    check_object(report, ("version", "projects"), ("parameters", "sources", "problems"))
    if type(report["version"]) is not int or report["version"] != 1:
        raise ValueError("Unsupported SDK report version")
    if "parameters" in report:
        check_string(report["parameters"])
    for source in check_array(report.get("sources", [])):
        check_string(source)
    for problem in check_array(report.get("problems", [])):
        check_object(problem, ("level", "text"), ("project",))
        if problem["level"] != "warning":
            raise ValueError("SDK reported an error or an unknown problem level")
        check_string(problem["text"])
        if "project" in problem:
            check_string(problem["project"])

    packages = {}
    count = 0
    for project in check_array(report["projects"]):
        check_object(project, ("path",), ("frameworks",))
        check_string(project["path"])
        for framework in check_array(project.get("frameworks", [])):
            check_object(framework, ("framework",), ("topLevelPackages", "transitivePackages"))
            check_string(framework["framework"])
            for field, relationship in RELATIONSHIPS:
                for entry in check_array(framework.get(field, [])):
                    count += 1
                    if count > MAX_PACKAGE_ENTRIES:
                        raise ValueError("Package entry limit exceeded")
                    optional = ("autoReferenced", "requestedVersion") if relationship == "direct" else ()
                    check_object(entry, ("id", "resolvedVersion"), optional)
                    if "requestedVersion" in entry and entry["requestedVersion"] is not None:
                        check_string(entry["requestedVersion"])
                    if "autoReferenced" in entry and entry["autoReferenced"] != "true":
                        raise ValueError("Invalid auto-reference flag")
                    key = package_identity(entry)
                    packages.setdefault(key, set()).add(relationship)

    return {
        "schema_version": 1,
        "packages": [
            {"id": package_id, "version": version, "relationships": sorted(relationships)}
            for (package_id, version), relationships in sorted(packages.items())
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    try:
        raw = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
        if len(raw) > MAX_INPUT_BYTES:
            raise ValueError("Report byte limit exceeded")
        report = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_object,
                            parse_constant=reject_constant)
        inventory = export_inventory(report)
    except (OSError, ValueError, RecursionError):
        print("Invalid, unsupported, or oversized .NET package report.", file=sys.stderr)
        return 2
    print(json.dumps(inventory, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
