import json
from pathlib import Path
import subprocess
import sys
import unittest

TOOL = Path(__file__).resolve().parents[1] / "tools" / "export_dependency_inventory.py"


def entry(package_id="Example.Package", version="1.2.3", **kwargs):
    return {"id": package_id, "resolvedVersion": version, **kwargs}


def framework(direct=(), transitive=()):
    return {
        "framework": "net10.0",
        "topLevelPackages": list(direct),
        "transitivePackages": list(transitive),
    }


def report(*frameworks):
    return {
        "version": 1,
        "parameters": "Synthetic command line",
        "projects": [{"path": "/synthetic/candidate.csproj", "frameworks": list(frameworks)}],
    }


class DependencyInventoryTests(unittest.TestCase):
    def cli(self, document):
        raw = document if isinstance(document, bytes) else json.dumps(document).encode()
        return subprocess.run([sys.executable, str(TOOL)], input=raw,
                              text=False, capture_output=True, check=False)

    def rejected(self, document):
        result = self.cli(document)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(result.stderr.splitlines(),
                         [b"Invalid, unsupported, or oversized .NET package report."])

    def test_merges_relationships_and_preserves_distinct_versions(self):
        src = report(framework(
            [entry("Z.Sample", "1.0", requestedVersion="[1.0, )", autoReferenced="true"),
             entry("A.Lib", "01.2.003.0-RC.1+Build.7")],
            [entry("A.LIB", "1.2.3-rc.1"), entry("a.lib", "1.2.4")],
        ))
        src["projects"].append({"path": "/synthetic/other.csproj", "frameworks": [
            {"framework": "net8.0", "topLevelPackages": [entry("a.lib", "1.2.3-Rc.1")]}
        ]})
        result = self.cli(src)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), {"schema_version": 1, "packages": [
            {"id": "a.lib", "version": "1.2.3-rc.1", "relationships": ["direct", "transitive"]},
            {"id": "a.lib", "version": "1.2.4", "relationships": ["transitive"]},
            {"id": "z.sample", "version": "1.0.0", "relationships": ["direct"]},
        ]})
        src["projects"].reverse()
        src["projects"][1]["frameworks"][0]["topLevelPackages"].reverse()
        self.assertEqual(result.stdout, self.cli(src).stdout)

    def test_retains_no_unneeded_metadata(self):
        src = report(framework([entry(requestedVersion="SENSITIVE_REQUESTED")]))
        src["parameters"] = "SENSITIVE_PARAMETERS"
        src["projects"][0]["path"] = "SENSITIVE_PATH"
        src["projects"][0]["frameworks"][0]["framework"] = "SENSITIVE_FRAMEWORK"
        src["sources"] = ["SENSITIVE_FEED"]
        src["problems"] = [{"level": "warning", "text": "SENSITIVE_DIAGNOSTIC", "project": "SENSITIVE_PROJECT"}]
        result = self.cli(src)
        self.assertEqual(result.returncode, 0)
        self.assertNotIn(b"SENSITIVE_", result.stdout)
        self.assertEqual(result.stderr, b"")

    def test_accepts_sdk_empty_shapes(self):
        for projects in ([], [{"path": "empty.csproj"}],
                         [{"path": "empty.csproj", "frameworks": [{"framework": "net10.0"}]}]):
            with self.subTest(projects=projects):
                result = self.cli({"version": 1, "projects": projects})
                self.assertEqual(result.returncode, 0)
                self.assertEqual(json.loads(result.stdout), {"schema_version": 1, "packages": []})

    def test_rejects_malformed_or_unsupported_schema_and_sdk_errors(self):
        for src in (
            {"version": 2, "projects": []}, {"version": True, "projects": []},
            {"version": "1", "projects": []}, {"version": 1, "projects": {}},
            {"version": 1, "projects": [], "invented": []},
            {"version": 1, "projects": [{"path": "x", "frameworks": [None]}]},
            {"version": 1, "projects": [], "problems": [{"level": "error", "text": "SENSITIVE"}]},
            b'{"version":1,"version":1,"projects":[]}', b'{"version":NaN,"projects":[]}',
            b'{"version":1,', b'\xff',
        ):
            with self.subTest(src=src):
                self.rejected(src)

    def test_rejects_non_packages_and_unresolved_versions(self):
        for package in (
            entry("../Foo"), entry("A..B"), entry("a" * 101), entry("A B"),
            entry(version=None), entry(version="[1.0,2.0)"),
            entry(version="1.*"), entry(version="1.2.3+"), entry(version="1.2.3-01"),
            entry(version="1.2.3-rc..4"), entry(version="2147483648.0.0"),
            entry(latestVersion="10.0.0"),
        ):
            with self.subTest(package=package):
                self.rejected(report(framework([package])))

    def test_limits_input_bytes_and_number_of_entries(self):
        self.rejected(b" " * (4 * 1024 * 1024 + 1))
        self.rejected(report(framework(transitive=[entry()] * 25_001)))


if __name__ == "__main__":
    unittest.main()
