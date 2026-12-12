import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TOOLS = Path(__file__).resolve().parents[1] / "tools"


def pkg(package_id, version, relationships=None):
    return {"id": package_id, "version": version,
            "relationships": ["direct"] if relationships is None else relationships}


class CandidateComponentDriftTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.baseline = self.directory / "synthetic-baseline.json"
        self.current = self.directory / "synthetic-current.json"

    def write_inventory(self, path, packages, version="0.1.0", schema=1):
        data = json.dumps({"schema_version": schema, "packages": packages}).encode()
        result = subprocess.run(
            [sys.executable, str(TOOLS / "export_candidate_components.py"), "--candidate-version", version],
            input=data, capture_output=True, check=False,
        )
        self.assertEqual(result.returncode, 0)
        path.write_bytes(result.stdout)

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, str(TOOLS / "compare_candidate_components.py"), "--baseline", str(self.baseline),
             "--current", str(self.current), *args], capture_output=True, check=False,
        )

    def rejected(self):
        result = self.cli()
        self.assertEqual(result.returncode, 2)
        self.assertFalse(result.stdout)
        self.assertEqual(result.stderr.splitlines(),
                         [b"Invalid, unsupported, or inaccessible candidate component evidence."])

    def test_distinguishes_added_removed_and_multiversion_changes(self):
        self.write_inventory(self.baseline, [
            pkg("old.package", "1.0.0"), pkg("old.package", "2.0.0"),
            pkg("multi.package", "1.0.0"), pkg("multi.package", "2.0.0"), pkg("same.package", "1.0.0"),
        ])
        self.write_inventory(self.current, [
            pkg("new.package", "4.0.0"), pkg("multi.package", "2.0.0"),
            pkg("multi.package", "3.0.0"), pkg("same.package", "1.0.0"),
        ], "0.2.0")
        result = self.cli()
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), {
            "baseline_candidate_version": "0.1.0", "current_candidate_version": "0.2.0",
            "scope": "component-evidence-package-version-sets-only",
            "added": [{"id": "new.package", "versions": ["4.0.0"]}],
            "removed": [{"id": "old.package", "versions": ["1.0.0", "2.0.0"]}],
            "changed_versions": [{"id": "multi.package", "before": ["1.0.0", "2.0.0"],
                                  "after": ["2.0.0", "3.0.0"], "added": ["3.0.0"], "removed": ["1.0.0"]}],
        })

    def test_counts_only_omits_labels_and_counts_distinct_version_entries(self):
        self.write_inventory(self.baseline, [
            pkg("hidden.old", "1.0.0"), pkg("hidden.multi", "1.0.0"), pkg("hidden.multi", "2.0.0"),
            pkg("hidden.same", "1.0.0"),
        ])
        self.write_inventory(self.current, [
            pkg("hidden.new", "8.0.0"), pkg("hidden.multi", "3.0.0"), pkg("hidden.same", "1.0.0", ["transitive"]),
        ], "9.0.0")
        result = self.cli("--counts-only")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), {
            "scope": "component-evidence-package-version-set-counts-only",
            "baseline_packages": 3, "current_packages": 3,
            "baseline_version_entries": 4, "current_version_entries": 3,
            "added_packages": 1, "removed_packages": 1, "changed_version_sets": 1, "unchanged_version_sets": 1,
        })
        for marker in (b"hidden.", b"9.0.0", b"8.0.0", str(self.directory).encode()):
            self.assertNotIn(marker, result.stdout)
        self.current.write_bytes(b'{}')
        rejected = self.cli("--counts-only")
        self.assertEqual(rejected.returncode, 2)
        self.assertFalse(rejected.stdout)

    def test_counts_only_invariant_under_reordering_and_relationship_edits(self):
        packages = [
            pkg("multi.synthetic", "1.0.0"), pkg("multi.synthetic", "2.0.0"),
            pkg("case.synthetic", "3.0.0"),
        ]
        self.write_inventory(self.baseline, packages, "1.1.0")
        self.write_inventory(self.current, packages, "1.2.0")
        unchanged = self.cli("--counts-only")
        self.assertEqual(unchanged.returncode, 0)
        data = json.loads(unchanged.stdout)
        self.assertEqual((data["unchanged_version_sets"], data["baseline_version_entries"],
                          data["current_version_entries"], data["changed_version_sets"]), (2, 3, 3, 0))
        changed_relationships = [
            {**component, "relationships": ["transitive"]} for component in reversed(packages)
        ]
        self.write_inventory(self.baseline, list(reversed(packages)), "1.1.0")
        self.write_inventory(self.current, changed_relationships, "2.0.0")
        reordered = self.cli("--counts-only")
        self.assertEqual(reordered.returncode, 0)
        self.assertEqual(reordered.stdout, unchanged.stdout)
        self.assertFalse(reordered.stderr)

    def test_identical_version_sets_ignore_relationship_only_changes(self):
        self.write_inventory(self.baseline, [pkg("same.package", "1.0.0", ["direct"])])
        self.write_inventory(self.current, [pkg("same.package", "1.0.0", ["transitive"])], "0.1.1")
        result = self.cli()
        self.assertEqual(result.returncode, 0)
        data = json.loads(result.stdout)
        self.assertEqual([data[key] for key in ("added", "removed", "changed_versions")], [[], [], []])
        self.assertNotIn(str(self.directory).encode(), result.stdout)

    def test_version_two_and_version_one_are_compared_only_by_package_versions(self):
        before = pkg("same.package", "1.0.0")
        after = dict(before, license={"status": "declared", "id": "MIT"})
        self.write_inventory(self.baseline, [before])
        self.write_inventory(self.current, [after], schema=2)
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([json.loads(result.stdout)[key] for key in
                          ("added", "removed", "changed_versions")], [[], [], []])
        doc = json.loads(self.current.read_bytes())
        doc["components"][0]["properties"][2]["value"] = "missing"
        self.current.write_text(json.dumps(doc), encoding="utf-8")
        self.rejected()

    def test_empty_baseline_sorted_output_and_repeatability(self):
        self.write_inventory(self.baseline, [])
        self.write_inventory(self.current, [pkg("z.lib", "2.0.0"), pkg("a.lib", "1.0.0")])
        first = self.cli()
        self.assertEqual(first.returncode, 0)
        self.assertEqual([item["id"] for item in json.loads(first.stdout)["added"]], ["a.lib", "z.lib"])
        self.assertEqual(self.cli().stdout, first.stdout)

    def test_current_and_baseline_must_both_be_canonical(self):
        for target in (self.baseline, self.current):
            self.write_inventory(self.baseline, [])
            self.write_inventory(self.current, [pkg("one.lib", "1.0.0")])
            doc = json.loads(target.read_bytes())
            doc["compositions"][0]["aggregate"] = "complete"
            target.write_bytes(json.dumps(doc).encode())
            self.rejected()
        self.write_inventory(self.baseline, [])
        self.write_inventory(self.current, [pkg("one.lib", "1.0.0")])
        doc = json.loads(self.current.read_bytes())
        doc["components"][0]["purl"] = "pkg:npm/one.lib@1.0.0"
        self.current.write_bytes(json.dumps(doc).encode())
        self.rejected()
        self.current.write_bytes(b'{"metadata":{},"metadata":{}}')
        self.rejected()

    def test_oversized_or_missing_files_fail_without_paths(self):
        self.write_inventory(self.baseline, [])
        self.rejected()
        with self.current.open("wb") as stream:
            stream.truncate(32 * 1024 * 1024 + 1)
        self.rejected()

    def test_symlink_evidence_is_rejected(self):
        self.write_inventory(self.baseline, [])
        try:
            self.current.symlink_to(self.baseline)
        except (NotImplementedError, OSError):
            self.skipTest("symlinks unavailable")
        self.rejected()


if __name__ == "__main__":
    unittest.main()
