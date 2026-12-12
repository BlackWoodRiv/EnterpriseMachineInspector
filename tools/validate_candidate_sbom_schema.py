"""Validate canonical EMI candidate component evidence against pinned CycloneDX 1.6.1.

Requires the optional jsonschema 4.x package. All schema resolution is local;
this tool does not verify binaries, dependency completeness, license claims or trust.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

from export_dependency_inventory import reject_constant, unique_object
from verify_candidate_evidence import MAX_COMPONENT_BYTES, verify_component_bytes

SCHEMA_ROOT = Path(__file__).resolve().parents[1] / "schemas" / "cyclonedx" / "1.6.1"
PINS = {
    "bom-1.6.schema.json": "efc54d749e32a6e16abd19394b80b4c67d846e12c782e04505130375f94ea541",
    "spdx.schema.json": "c41917196639055e9f9670811bac23ef777732144f3ff5a2f39686f61580dbe6",
    "jsf-0.82.schema.json": "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
    "LICENSE": "6c29f22a4a7385285c6f579ec9f33c5e989f00739d6b257243a0b082ec9447ae",
}
MAX_SCHEMA_BYTES = 512 * 1024


def load_pinned_schemas(root=SCHEMA_ROOT):
    schemas = {}
    for name, digest in PINS.items():
        with (root / name).open("rb") as stream:
            raw = stream.read(MAX_SCHEMA_BYTES + 1)
        if len(raw) > MAX_SCHEMA_BYTES or sha256(raw).hexdigest() != digest:
            raise ValueError("Pinned CycloneDX bundle digest mismatch")
        if name.endswith(".json"):
            schemas[name] = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                                       parse_constant=reject_constant)
    return schemas


def validate(data, version, inventory_schema=None):
    from jsonschema import Draft7Validator
    from referencing import Registry, Resource
    from referencing.exceptions import NoSuchResource

    count = verify_component_bytes(data, version, inventory_schema)
    schemas = load_pinned_schemas()
    resources = [(schema["$id"], Resource.from_contents(schema))
                 for schema in schemas.values()]

    def no_external_retrieval(uri):
        raise NoSuchResource(ref=uri)

    registry = Registry(retrieve=no_external_retrieval).with_resources(resources)
    root = schemas["bom-1.6.schema.json"]
    Draft7Validator.check_schema(root)
    document = json.loads(data.decode("utf-8-sig"), object_pairs_hook=unique_object,
                          parse_constant=reject_constant)
    if not Draft7Validator(root, registry=registry).is_valid(document):
        raise ValueError("CycloneDX schema rejected canonical component evidence")
    return {"component_records": count, "cyclonedx": "1.6",
            "schema_bundle": "1.6.1", "scope": "canonical-profile-and-official-schema-only"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-version", required=True)
    parser.add_argument("--inventory-schema", type=int, choices=(1, 2, 3))
    args = parser.parse_args()
    try:
        data = sys.stdin.buffer.read(MAX_COMPONENT_BYTES + 1)
        result = validate(data, args.candidate_version, args.inventory_schema)
    except ImportError:
        print("Offline schema validation requires the optional jsonschema dependency.", file=sys.stderr)
        return 2
    except (OSError, ValueError, RecursionError):
        print("Invalid candidate component evidence or pinned CycloneDX schema bundle.", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
