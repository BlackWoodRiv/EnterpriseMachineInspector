import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))
from export_candidate_components import component_evidence
from validate_candidate_sbom_schema import PINS, SCHEMA_ROOT, load_pinned_schemas, validate


class PinnedSchemaTests(unittest.TestCase):
    def test_exact_offline_bundle(self):
        schemas = load_pinned_schemas()
        self.assertEqual(set(schemas), {name for name in PINS if name.endswith(".json")})
        self.assertEqual(schemas["bom-1.6.schema.json"]["$id"],
                         "http://cyclonedx.org/schema/bom-1.6.schema.json")

    def test_modified_schema_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in PINS:
                (root / name).write_bytes((SCHEMA_ROOT / name).read_bytes())
            with (root / "spdx.schema.json").open("ab") as stream:
                stream.write(b" ")
            with self.assertRaises(ValueError):
                load_pinned_schemas(root)


@unittest.skipUnless(importlib.util.find_spec("jsonschema"), "optional jsonschema dependency unavailable")
class OfficialSchemaTests(unittest.TestCase):
    def fixture(self, schema=2, empty=False):
        package = {"id": "test.library", "version": "1.2.3", "relationships": ["direct"]}
        if schema == 2:
            package["license"] = {"status": "declared", "id": "MIT"}
        inventory = {"schema_version": schema, "packages": [] if empty else [package]}
        return component_evidence(inventory, "0.1.0")

    def test_official_schema_accepts_both_profiles_and_empty_inventory(self):
        for schema in (1, 2):
            for empty in (False, True):
                with self.subTest(schema=schema, empty=empty):
                    result = validate(json.dumps(self.fixture(schema, empty)).encode(), "0.1.0", schema)
                    self.assertEqual(result["component_records"], 0 if empty else 1)
                    self.assertEqual(result["schema_bundle"], "1.6.1")

    def test_explicit_graph_profile_official_schema_and_tampering(self):
        packages = [
            {"id": "a.lib", "version": "1.2.3", "relationships": ["direct"],
             "license": {"status": "declared", "id": "MIT"}},
            {"id": "b.lib", "version": "1.2.3", "relationships": ["transitive"],
             "license": {"status": "conflicting"}},
        ]
        edges = [
            {"from": "emi:candidate", "to": "pkg:nuget/a.lib@1.2.3", "source": "declared"},
            {"from": "pkg:nuget/a.lib@1.2.3", "to": "pkg:nuget/b.lib@1.2.3", "source": "observed"},
        ]
        document = component_evidence({"schema_version": 3, "packages": packages, "edges": edges}, "0.1.0")
        self.assertEqual(validate(json.dumps(document).encode(), "0.1.0", 3)["component_records"], 2)
        empty = component_evidence({"schema_version": 3, "packages": [], "edges": []}, "0.1.0")
        self.assertEqual(validate(json.dumps(empty).encode(), "0.1.0", 3)["component_records"], 0)
        for mutate in (
            lambda doc: doc["dependencies"][0]["dependsOn"].append("dangling"),
            lambda doc: doc["dependencies"].pop(),
            lambda doc: doc["components"][1].update(licenses=[{"license": {"id": "MIT"}}]),
            lambda doc: next(p for p in doc["metadata"]["properties"]
                             if p["name"] == "emi:dependency:edge-count").update(value="99"),
        ):
            changed = json.loads(json.dumps(document))
            mutate(changed)
            with self.assertRaises(ValueError):
                validate(json.dumps(changed).encode(), "0.1.0", 3)
        with self.assertRaises(ValueError):
            validate(json.dumps(document).encode(), "0.1.0", 2)

    def test_reconciled_source_records_official_schema_and_tampering(self):
        records = [
            {"source": "package-metadata", "status": "declared", "id": "MIT"},
            {"source": "supplied-review", "status": "declared", "id": "Apache-2.0"},
        ]
        package = {"id": "a.lib", "version": "1.2.3", "relationships": ["direct"],
                   "license_sources": records}
        document = component_evidence({"schema_version": 3, "packages": [package], "edges": []}, "0.1.0")
        self.assertEqual(validate(json.dumps(document).encode(), "0.1.0", 3)["component_records"], 1)
        for mutate in (
            lambda doc: doc["components"][0]["properties"][2].update(value="missing"),
            lambda doc: doc["components"][0]["properties"][-1].update(value="supplied-review|declared|MIT"),
            lambda doc: doc["components"][0]["properties"].pop(),
            lambda doc: doc["components"][0].update(licenses=[{"license": {"id": "MIT"}}]),
        ):
            changed = json.loads(json.dumps(document))
            mutate(changed)
            with self.assertRaises(ValueError):
                validate(json.dumps(changed).encode(), "0.1.0", 3)

    def test_official_schema_rejects_invalid_license_and_component_type(self):
        from jsonschema import Draft7Validator
        from referencing import Registry, Resource
        schemas = load_pinned_schemas()
        registry = Registry().with_resources(
            (schema["$id"], Resource.from_contents(schema)) for schema in schemas.values())
        validator = Draft7Validator(schemas["bom-1.6.schema.json"], registry=registry)
        for field in ("license", "type"):
            document = self.fixture()
            if field == "license":
                document["components"][0]["licenses"][0]["license"]["id"] = "not-a-valid-spdx-id"
            else:
                document["components"][0]["type"] = "invented"
            self.assertFalse(validator.is_valid(document))

    def test_canonical_rejection_remains_independent(self):
        document = self.fixture()
        document["metadata"]["properties"][2]["value"] = "99"
        with self.assertRaises(ValueError):
            validate(json.dumps(document).encode(), "0.1.0", 2)

    def test_cli_reports_fixed_diagnostics(self):
        result = subprocess.run(
            [sys.executable, str(TOOLS / "validate_candidate_sbom_schema.py"), "--candidate-version", "0.1.0"],
            input=b'{"private-canary":true}', capture_output=True, check=False)
        self.assertEqual(result.returncode, 2)
        self.assertFalse(result.stdout)
        self.assertNotIn(b"private-canary", result.stderr)


if __name__ == "__main__":
    unittest.main()
