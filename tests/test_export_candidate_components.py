import json
from pathlib import Path
import subprocess
import sys
import unittest

TOOL = Path(__file__).resolve().parents[1] / "tools" / "export_candidate_components.py"


def inventory(*packages):
    return {"schema_version": 1, "packages": list(packages)}


def package(package_id="example.library", version="1.2.3", relationships=None):
    if relationships is None:
        relationships = ["direct"]
    return {"id": package_id, "version": version, "relationships": relationships}


class CandidateComponentTests(unittest.TestCase):
    def cli(self, document, version="0.1.0-rc.1+build.2"):
        raw = document if isinstance(document, bytes) else json.dumps(document).encode()
        return subprocess.run([sys.executable, str(TOOL), "--candidate-version", version],
                              input=raw, capture_output=True, check=False)

    def rejected(self, document, version="0.1.0"):
        result = self.cli(document, version)
        self.assertEqual(result.returncode, 2)
        self.assertFalse(result.stdout)
        # Compare the exact logical diagnostic, independent of platform newline translation.
        self.assertEqual(result.stderr.splitlines(),
                         [b"Invalid candidate version or invalid, unsupported, or oversized inventory."])

    def test_explicit_root_component_and_nuget_package_url(self):
        result = self.cli(inventory(package("some-lib.core", "1.2.3.4-preview.1", ["transitive", "direct"])))
        self.assertEqual(result.returncode, 0)
        data = json.loads(result.stdout)
        self.assertEqual((data["bomFormat"], data["specVersion"], data["version"]), ("CycloneDX", "1.6", 1))
        root = data["metadata"]["component"]
        self.assertEqual((root["type"], root["name"], root["version"]),
                         ("application", "EnterpriseMachineInspector", "0.1.0-rc.1+build.2"))
        self.assertEqual(data["components"], [{
            "type": "library", "name": "some-lib.core", "version": "1.2.3.4-preview.1",
            "bom-ref": "pkg:nuget/some-lib.core@1.2.3.4-preview.1", "purl": "pkg:nuget/some-lib.core@1.2.3.4-preview.1",
            "properties": [{"name": "emi:nuget:relationship", "value": "direct,transitive"}],
        }])

    def test_empty_input_is_not_claimed_complete_or_signed(self):
        result = self.cli(inventory())
        self.assertEqual(result.returncode, 0)
        data = json.loads(result.stdout)
        self.assertEqual(data["components"], [])
        self.assertEqual(data["compositions"], [{"aggregate": "unknown", "assemblies": ["emi:candidate"]}])
        for absent in ("dependencies", "signature", "serialNumber", "vulnerabilities"):
            self.assertNotIn(absent, data)
        self.assertNotIn("timestamp", data["metadata"])
        self.assertIn("binary-not-verified", result.stdout.decode())

    def test_output_is_deterministic_for_permuted_input(self):
        first = package("b.lib", "2.0.0", ["transitive", "direct"])
        second = package("a.lib", "1.0.0")
        result = self.cli(inventory(first, second))
        self.assertEqual(result.returncode, 0)
        first["relationships"].reverse()
        self.assertEqual(result.stdout, self.cli(inventory(second, first)).stdout)

    def test_invalid_candidate_version_is_not_echoed(self):
        for version in ("", "01.2.3", "1.2", "1.2.3.4", "1.2.3-01", "credential@example.invalid"):
            with self.subTest(version=version):
                self.rejected(inventory(), version)

    def test_invalid_or_duplicate_packages_and_fields_are_rejected(self):
        for document in (
            inventory(package(), package()), inventory(package("Example.Library")),
            inventory(package("../library")), inventory(package(version="1.2.3+build")),
            inventory(package(relationships=["direct", "direct"])),
            inventory(package(relationships=[{}])), inventory(package(relationships=[])),
            inventory(package(relationships=["optional"])), inventory(dict(package(), source="not-read")),
            {"schema_version": True, "packages": []}, {"schema_version": 3, "packages": []},
            {"schema_version": 1, "packages": [{"id": "missing-other-fields"}]},
            b'{"schema_version":1,"schema_version":1,"packages":[]}', b'{"schema_version":1,',
        ):
            with self.subTest(document=document):
                self.rejected(document)

    def test_version_two_supplied_license_coverage_and_provenance(self):
        packages = [
            dict(package("a.lib"), license={"status": "declared", "id": "MIT"}),
            dict(package("b.lib"), license={"status": "missing"}),
            dict(package("c.lib"), license={"status": "access-denied"}),
            dict(package("d.lib"), license={"status": "unsupported"}),
            dict(package("e.lib"), license={"status": "not-collected"}),
        ]
        document = {"schema_version": 2, "packages": packages}
        result = self.cli(document)
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data["components"][0]["licenses"], [{"license": {"id": "MIT"}}])
        for item, status in zip(data["components"], ("declared", "missing", "access-denied", "unsupported", "not-collected")):
            properties = {p["name"]: p["value"] for p in item["properties"]}
            self.assertEqual(properties["emi:license:coverage"], status)
            self.assertEqual(properties["emi:license:source"], "supplied-declaration;not-verified")
            self.assertEqual(properties["emi:nuget:relationship-source"], "supplied-aggregate-package-labels;edges-not-established")
            if status != "declared":
                self.assertNotIn("licenses", item)
        properties = {p["name"]: p["value"] for p in data["metadata"]["properties"]}
        for status in ("declared", "missing", "access-denied", "unsupported", "not-collected"):
            self.assertEqual(properties[f"emi:license:{status}-count"], "1")
        self.assertNotIn("dependencies", data)
        self.assertEqual(data["compositions"][0]["aggregate"], "unknown")
        self.assertEqual(result.stdout, self.cli({"schema_version": 2, "packages": list(reversed(packages))}).stdout)

    def test_version_two_rejects_conflicting_or_unsupported_license_claims(self):
        for evidence in (
            {}, [], {"status": []}, {"status": "declared"},
            {"status": "declared", "id": "MIT OR Apache-2.0"},
            {"status": "declared", "id": "not-an-spdx-id"},
            {"status": "declared", "id": ["MIT"]},
            {"status": "missing", "id": "MIT"},
            {"status": "access-denied", "id": None},
            {"status": "declared", "id": "MIT", "text": "not-exported"},
            {"status": "verified"},
        ):
            with self.subTest(evidence=evidence):
                self.rejected({"schema_version": 2, "packages": [dict(package(), license=evidence)]})
        self.rejected({"schema_version": 2, "packages": [package()]})
        self.rejected(inventory(dict(package(), license={"status": "missing"})))

    def test_version_two_empty_inventory_does_not_claim_completeness(self):
        result = self.cli({"schema_version": 2, "packages": []})
        self.assertEqual(result.returncode, 0)
        data = json.loads(result.stdout)
        self.assertEqual(data["components"], [])
        self.assertEqual(data["compositions"][0]["aggregate"], "unknown")
        properties = {p["name"]: p["value"] for p in data["metadata"]["properties"]}
        self.assertEqual(properties["emi:license:declared-count"], "0")
        self.assertNotIn("dependencies", data)

    def test_explicit_graph_and_conflicting_license(self):
        packages = [
            dict(package("a.lib"), license={"status": "declared", "id": "MIT"}),
            dict(package("b.lib", relationships=["transitive"]), license={"status": "conflicting"}),
        ]
        edges = [
            {"from": "emi:candidate", "to": "pkg:nuget/a.lib@1.2.3", "source": "declared"},
            {"from": "pkg:nuget/a.lib@1.2.3", "to": "pkg:nuget/b.lib@1.2.3", "source": "both"},
        ]
        document = {"schema_version": 3, "packages": packages, "edges": edges}
        result = self.cli(document)
        self.assertEqual(result.returncode, 0, result.stderr)
        bom = json.loads(result.stdout)
        self.assertEqual(bom["dependencies"], [
            {"ref": "emi:candidate", "dependsOn": ["pkg:nuget/a.lib@1.2.3"]},
            {"ref": "pkg:nuget/a.lib@1.2.3", "dependsOn": ["pkg:nuget/b.lib@1.2.3"]},
        ])
        self.assertNotIn("licenses", bom["components"][1])
        self.assertIn({"name": "emi:license:conflicting-count", "value": "1"}, bom["metadata"]["properties"])
        self.assertIn({"name": "emi:dependency:edge", "value": "both|pkg:nuget/a.lib@1.2.3|pkg:nuget/b.lib@1.2.3"},
                      bom["metadata"]["properties"])
        self.assertEqual(bom["compositions"][0]["aggregate"], "unknown")
        self.assertEqual(result.stdout, self.cli({**document, "packages": packages[::-1], "edges": edges[::-1]}).stdout)
        for invalid in (
            edges + [edges[0]],
            [{"from": "unknown", "to": edges[0]["to"], "source": "declared"}],
            [{"from": edges[0]["to"], "to": edges[0]["to"], "source": "declared"}],
            [{"from": "emi:candidate", "to": "emi:candidate", "source": "declared"}],
            [{**edges[0], "source": "verified"}],
            [{**edges[0], "to": []}],
            [edges[0]] * 2049,
        ):
            self.rejected({**document, "edges": invalid})
        self.rejected({**document, "packages": packages * 257})
        self.rejected({**document, "packages": [dict(packages[0], license={"status": "conflicting", "id": "MIT"})]})
        self.rejected({"schema_version": 2, "packages": [packages[1]]})
        empty = self.cli({"schema_version": 3, "packages": [], "edges": []})
        self.assertEqual(empty.returncode, 0)
        self.assertEqual(json.loads(empty.stdout)["dependencies"], [])

    def test_reconciled_license_source_conflicts_and_missing_coverage(self):
        declared = {"source": "package-metadata", "status": "declared", "id": "MIT"}
        agreeing = {"source": "supplied-review", "status": "declared", "id": "MIT"}
        different = {**agreeing, "id": "Apache-2.0"}
        denied = {"source": "lock-metadata", "status": "access-denied"}
        missing = {"source": "lock-metadata", "status": "missing"}
        not_collected = {"source": "supplied-review", "status": "not-collected"}
        unsupported = {"source": "supplied-review", "status": "unsupported"}
        for records, expected, identifier in (
            ([declared, agreeing], "declared", "MIT"),
            ([declared, denied], "declared", "MIT"),
            ([declared, different, denied], "conflicting", None),
            ([denied, unsupported], "unsupported", None),
            ([denied, not_collected], "access-denied", None),
            ([missing, not_collected], "not-collected", None),
            ([missing], "missing", None),
        ):
            with self.subTest(records=records):
                document = {"schema_version": 3, "edges": [], "packages": [
                    dict(package(), license_sources=records)]}
                result = self.cli(document)
                self.assertEqual(result.returncode, 0, result.stderr)
                bom = json.loads(result.stdout)
                component = bom["components"][0]
                self.assertIn({"name": "emi:license:coverage", "value": expected}, component["properties"])
                self.assertIn({"name": "emi:license:source", "value": "reconciled-supplied-sources;not-verified"},
                              component["properties"])
                self.assertEqual(sum(p["name"] == "emi:license:source-record" for p in component["properties"]), len(records))
                if identifier:
                    self.assertEqual(component["licenses"], [{"license": {"id": identifier}}])
                else:
                    self.assertNotIn("licenses", component)
                document["packages"][0]["license_sources"] = records[::-1]
                self.assertEqual(result.stdout, self.cli(document).stdout)

        for records in (
            [], [declared, declared], [declared] * 4,
            [{**declared, "source": "unknown"}],
            [{**declared, "id": "unrecognized"}],
            [{**denied, "id": "MIT"}],
            [{"source": "package-metadata", "status": "conflicting"}],
            [{"source": [], "status": "missing"}],
            [dict(declared, path="not-allowed")],
        ):
            self.rejected({"schema_version": 3, "edges": [], "packages": [
                dict(package(), license_sources=records)]})
        self.rejected({"schema_version": 3, "edges": [], "packages": [
            dict(package(), license={"status": "missing"}, license_sources=[declared])]})
        self.rejected({"schema_version": 2, "packages": [dict(package(), license_sources=[declared])]})

    def test_limits_input_bytes_and_package_count(self):
        self.rejected(b" " * (4 * 1024 * 1024 + 1))
        self.rejected(inventory(*([package()] * 25_001)))


if __name__ == "__main__":
    unittest.main()
