"""Verify supplied local candidate artifacts and component-list evidence.

The explicit artifact names must match the checksum manifest exactly. A match
does not authenticate the manifest, confirm binary components, or approve release.
"""

import argparse
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import sys

from candidate_checksums import (
    MAX_FILE_BYTES, MAX_MANIFEST_BYTES, directory_root, hash_entry, identity,
    open_windows_file, plain_file, read_manifest, reparse, safe_names, same_path_entry,
)
from export_candidate_components import component_evidence, require_candidate_version
from export_dependency_inventory import MAX_PACKAGE_ENTRIES, reject_constant, unique_object

MAX_COMPONENT_BYTES = 32 * 1024 * 1024


class EvidenceMismatch(ValueError):
    """The supplied evidence does not agree with the explicit candidate inputs."""


def capture_small_entry(root, name, maximum):
    """Open and read only a stable bounded named entry, without following a final symlink."""
    path, dir_fd, directory_stat = root
    if dir_fd is None:
        def verify_directory():
            current = path.lstat()
            if reparse(current) or not os.path.samestat(directory_stat, current):
                raise ValueError("Artifact directory changed")

        verify_directory()
        entry = path / name
        before = entry.lstat()
    else:
        def verify_directory():
            pass

        entry = name
        before = os.stat(entry, dir_fd=dir_fd, follow_symlinks=False)

    if not plain_file(before) or not 0 <= before.st_size <= maximum:
        raise ValueError("Expected a bounded regular metadata file")
    if dir_fd is None:
        fd = open_windows_file(entry)
    else:
        fd = os.open(entry, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)

    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not plain_file(opened) or not same_path_entry(before, opened, compare_times=dir_fd is not None):
            raise ValueError("Metadata changed before reading")
        data = stream.read(opened.st_size + 1)
        if len(data) != opened.st_size or identity(opened) != identity(os.fstat(stream.fileno())):
            raise ValueError("Metadata changed during reading")
        verify_directory()
        current = entry.lstat() if dir_fd is None else os.stat(entry, dir_fd=dir_fd, follow_symlinks=False)
        if not plain_file(current) or not same_path_entry(current, opened, compare_times=dir_fd is not None):
            raise ValueError("Metadata was replaced")
    return data


def verify_component_bytes(data, version):
    """Accept the exact REL-05C evidence shape, not general CycloneDX documents."""
    parsed = json.loads(data.decode("utf-8-sig"), object_pairs_hook=unique_object,
                        parse_constant=reject_constant)
    if not isinstance(parsed, dict) or type(parsed.get("version")) is not int:
        raise ValueError("Invalid component evidence format")
    components = parsed.get("components")
    if not isinstance(components, list) or len(components) > MAX_PACKAGE_ENTRIES:
        raise ValueError("Invalid component list")
    packages = []
    for component in components:
        if not isinstance(component, dict):
            raise ValueError("Invalid component")
        properties = component.get("properties")
        if not isinstance(properties, list) or len(properties) != 1 or not isinstance(properties[0], dict):
            raise ValueError("Invalid component properties")
        relation = properties[0].get("value")
        if not isinstance(relation, str):
            raise ValueError("Invalid component relationship")
        packages.append({"id": component.get("name"), "version": component.get("version"),
                         "relationships": relation.split(",")})

    canonical = component_evidence({"schema_version": 1, "packages": packages}, version)
    if parsed != canonical:
        raise EvidenceMismatch("Component evidence does not match canonical shape or candidate version")
    return len(components)


def verify_candidate(directory, manifest_name, component_name, version, names):
    require_candidate_version(version)
    names = safe_names(names)
    safe_names([manifest_name, component_name])
    if manifest_name.casefold() in {name.casefold() for name in names} or component_name not in names:
        raise EvidenceMismatch("Manifest cannot cover itself, and components must be explicitly supplied")

    with directory_root(directory) as root:
        manifest = read_manifest(io.BytesIO(capture_small_entry(root, manifest_name, MAX_MANIFEST_BYTES)))
        if names != [record["name"] for record in manifest["artifacts"]]:
            raise EvidenceMismatch("Explicit artifact names do not exactly match the checksum manifest")

        component_count = None
        for expected in manifest["artifacts"]:
            name = expected["name"]
            if name == component_name:
                # The exact bytes used for verification are also parsed; there is no second open.
                data = capture_small_entry(root, name, min(MAX_COMPONENT_BYTES, expected["size"] + 1))
                actual = {"name": name, "size": len(data), "sha256": sha256(data).hexdigest()}
                if actual != expected:
                    raise EvidenceMismatch("Component file does not match its checksum record")
                component_count = verify_component_bytes(data, version)
            else:
                actual = hash_entry(root, name, min(MAX_FILE_BYTES, expected["size"] + 1))
                if actual != expected:
                    raise EvidenceMismatch("Artifact does not match its checksum record")

    return {"verified_artifacts": len(names), "component_records": component_count,
            "scope": "checksum-and-component-evidence-only"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True, help="Local candidate artifact directory")
    parser.add_argument("--manifest", required=True, help="Checksum manifest basename in the directory")
    parser.add_argument("--components", required=True, help="CycloneDX component evidence basename")
    parser.add_argument("--candidate-version", required=True, help="Expected candidate SemVer")
    parser.add_argument("names", metavar="NAME", nargs="+", help="Exact artifact names, including component evidence")
    args = parser.parse_args()
    try:
        result = verify_candidate(args.directory, args.manifest, args.components, args.candidate_version, args.names)
    except EvidenceMismatch:
        print("Candidate files, manifest, or component evidence do not agree.", file=sys.stderr)
        return 1
    except (OSError, ValueError, RecursionError):
        print("Invalid or inaccessible candidate evidence.", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
