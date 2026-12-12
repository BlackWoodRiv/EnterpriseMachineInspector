import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TOOLS = Path(__file__).resolve().parents[1] / "tools"


class CandidateEvidenceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.binary = self.directory / "fixture.exe"
        self.binary.write_bytes(b"synthetic release binary")
        self.components = self.directory / "components.json"
        inventory = {"schema_version": 1, "packages": [
            {"id": "test.library", "version": "1.0.0", "relationships": ["direct"]},
        ]}
        generated = self.tool("export_candidate_components", "--candidate-version", "0.1.0",
                              data=json.dumps(inventory).encode())
        self.assertEqual(generated.returncode, 0)
        self.components.write_bytes(generated.stdout)
        self.manifest = self.directory / "checksums.json"
        self.update_manifest()

    def tool(self, tool, *args, data=b""):
        return subprocess.run([sys.executable, str(TOOLS / f"{tool}.py"), *args],
                              input=data, capture_output=True, check=False)

    def update_manifest(self, names=("fixture.exe", "components.json")):
        result = self.tool("candidate_checksums", "create", "--directory", str(self.directory), *names)
        self.assertEqual(result.returncode, 0)
        self.manifest.write_bytes(result.stdout)

    def verify(self, names=("fixture.exe", "components.json"), *,
               manifest="checksums.json", components="components.json", version="0.1.0",
               inventory_schema=None):
        profile = [] if inventory_schema is None else ["--inventory-schema", str(inventory_schema)]
        return self.tool("verify_candidate_evidence", "--directory", str(self.directory),
                         "--manifest", manifest, "--components", components, "--candidate-version", version, *profile, *names)

    def rejected(self, result, code=1):
        self.assertEqual(result.returncode, code)
        self.assertFalse(result.stdout)
        self.assertNotIn(str(self.directory).encode(), result.stderr)

    def test_end_to_end_and_no_candidate_writes(self):
        before = {p.name: (p.stat().st_mtime_ns, p.read_bytes()) for p in self.directory.iterdir()}
        verified = self.verify(names=("components.json", "fixture.exe"))
        self.assertEqual(verified.returncode, 0)
        self.assertFalse(verified.stderr)
        self.assertEqual(json.loads(verified.stdout), {"verified_artifacts": 2, "component_records": 1,
                                                       "scope": "checksum-and-component-evidence-only"})
        self.assertEqual(before, {p.name: (p.stat().st_mtime_ns, p.read_bytes()) for p in self.directory.iterdir()})

    def write_v2(self, packages=None):
        if packages is None:
            packages = [
                {"id": "test.library", "version": "1.0.0", "relationships": ["direct"],
                 "license": {"status": "declared", "id": "MIT"}},
                {"id": "unknown.library", "version": "2.0.0", "relationships": ["transitive"],
                 "license": {"status": "access-denied"}},
            ]
        generated = self.tool("export_candidate_components", "--candidate-version", "0.1.0",
                              data=json.dumps({"schema_version": 2, "packages": packages}).encode())
        self.assertEqual(generated.returncode, 0)
        self.components.write_bytes(generated.stdout)
        self.update_manifest()
        return json.loads(generated.stdout)

    def test_version_two_end_to_end_and_explicit_profile(self):
        self.rejected(self.verify(inventory_schema=2))
        self.write_v2()
        for profile in (None, 2):
            verified = self.verify(inventory_schema=profile)
            self.assertEqual(verified.returncode, 0, verified.stderr)
            self.assertEqual(json.loads(verified.stdout)["component_records"], 2)
        self.rejected(self.verify(inventory_schema=1))
        self.write_v2([])
        verified = self.verify(inventory_schema=2)
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertEqual(json.loads(verified.stdout)["component_records"], 0)

    def test_version_two_rejects_tampered_coverage_even_with_updated_manifest(self):
        original = self.write_v2()
        mutations = (
            lambda doc: doc["metadata"]["properties"][2].update(value="99"),
            lambda doc: doc["components"][0]["properties"][1].update(value="verified-edges"),
            lambda doc: doc["components"][1].update(licenses=[{"license": {"id": "MIT"}}]),
            lambda doc: doc["components"][0]["licenses"][0]["license"].update(name="invented"),
            lambda doc: doc.update(dependencies=[{"ref": "emi:candidate", "dependsOn": ["dangling"]}]),
            lambda doc: doc["components"][0].update(extra="unexpected"),
        )
        for mutate in mutations:
            with self.subTest(mutation=mutate):
                changed = json.loads(json.dumps(original))
                mutate(changed)
                self.components.write_text(json.dumps(changed), encoding="utf-8")
                self.update_manifest()
                self.rejected(self.verify(inventory_schema=2))

    def test_exact_artifact_set_and_components_membership(self):
        self.rejected(self.verify(names=("components.json",)))
        self.rejected(self.verify(names=("fixture.exe", "components.json", "extra.exe")))
        self.rejected(self.verify(names=("fixture.exe",)))
        self.rejected(self.verify(names=("fixture.exe", "components.json", "checksums.json")))
        self.rejected(self.verify(names=("fixture.exe", "components.json", "COMPONENTS.JSON")), 2)
        self.rejected(self.verify(components="unsupplied.json"))

    def test_same_size_artifact_and_component_tampering(self):
        self.binary.write_bytes(b"x" * len(b"synthetic release binary"))
        self.rejected(self.verify())
        self.binary.write_bytes(b"synthetic release binary")
        content = self.components.read_bytes()
        self.components.write_bytes(content.replace(b"test.library", b"fake.library"))
        self.assertEqual(len(content), self.components.stat().st_size)
        self.rejected(self.verify())

    def test_manifest_updated_but_wrong_component_claims_still_rejected(self):
        self.rejected(self.verify(version="0.1.1"))
        original = json.loads(self.components.read_bytes())
        changed = json.loads(self.components.read_bytes())
        changed["components"][0]["purl"] = "pkg:nuget/wrong.name@1.0.0"
        self.components.write_text(json.dumps(changed), encoding="utf-8")
        self.update_manifest()
        self.rejected(self.verify())
        original["compositions"][0]["aggregate"] = "complete"
        self.components.write_text(json.dumps(original), encoding="utf-8")
        self.update_manifest()
        self.rejected(self.verify())

    def test_invalid_manifest_or_malformed_component_documents(self):
        self.manifest.write_bytes(b'{"schema_version":1,"schema_version":1,"artifacts":[]}')
        self.rejected(self.verify(), 2)
        self.components.write_bytes(b'{"version":1,"version":1,"components":[]}')
        self.update_manifest()
        self.rejected(self.verify(), 2)

    def test_basename_and_symlink_boundaries(self):
        self.rejected(self.verify(manifest="../checksums.json"), 2)
        self.rejected(self.verify(names=("../fixture.exe", "components.json")), 2)
        self.rejected(self.verify(components="../components.json"), 2)
        target = self.directory / "real-components.json"
        self.components.rename(target)
        try:
            self.components.symlink_to(target)
        except (NotImplementedError, OSError):
            self.skipTest("symlinks unavailable")
        self.rejected(self.verify(), 2)
        self.components.unlink()
        target.rename(self.components)
        manifest_target = self.directory / "real-checksums.json"
        self.manifest.rename(manifest_target)
        self.manifest.symlink_to(manifest_target)
        self.rejected(self.verify(), 2)


if __name__ == "__main__":
    unittest.main()
