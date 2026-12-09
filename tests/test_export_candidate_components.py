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
            {"schema_version": True, "packages": []}, {"schema_version": 2, "packages": []},
            {"schema_version": 1, "packages": [{"id": "missing-other-fields"}]},
            b'{"schema_version":1,"schema_version":1,"packages":[]}', b'{"schema_version":1,',
        ):
            with self.subTest(document=document):
                self.rejected(document)

    def test_limits_input_bytes_and_package_count(self):
        self.rejected(b" " * (4 * 1024 * 1024 + 1))
        self.rejected(inventory(*([package()] * 25_001)))


if __name__ == "__main__":
    unittest.main()
