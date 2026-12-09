import json
from pathlib import Path
import subprocess
import sys
import unittest

TOOL = Path(__file__).resolve().parents[1] / "tools" / "summarize_candidate_manifest.py"
HASH = "a" * 64


def entry(name, size, digest=HASH):
    return {"name": name, "size": size, "sha256": digest}


def manifest(*artifacts):
    return {"schema_version": 1, "artifacts": list(artifacts)}


class ChecksumManifestSummaryTests(unittest.TestCase):
    def cli(self, document):
        raw = document if isinstance(document, bytes) else json.dumps(document).encode()
        return subprocess.run([sys.executable, str(TOOL)], input=raw,
                              capture_output=True, check=False)

    def rejected(self, document):
        result = self.cli(document)
        self.assertEqual(result.returncode, 2)
        self.assertFalse(result.stdout)
        self.assertEqual(result.stderr.splitlines(),
                         [b"Invalid, unsupported, or oversized checksum manifest."])

    def test_summary_is_metadata_only_and_deterministic(self):
        names = ["synthetic-nonexistent-first.exe", "synthetic-nonexistent-second.zip"]
        rows = [entry(names[0], 1024), entry(names[1], 230)]
        result = self.cli(manifest(*rows))
        self.assertEqual(result.returncode, 0)
        self.assertFalse(result.stderr)
        self.assertEqual(json.loads(result.stdout), {"artifact_count": 2, "total_bytes": 1254, "largest_bytes": 1024})
        self.assertEqual(self.cli(manifest(*reversed(rows))).stdout, result.stdout)
        for marker in (*names, HASH, "sha256", "verified"):
            self.assertNotIn(marker.encode(), result.stdout)

    def test_zero_sized_artifact(self):
        result = self.cli(manifest(entry("empty.txt", 0)))
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), {"artifact_count": 1, "total_bytes": 0, "largest_bytes": 0})

    def test_rejects_malformed_unknown_and_duplicate_fields(self):
        for bad in (b"{", b'{"a":1,"a":2}', b"\xff", manifest(),
                    {"schema_version": 2, "artifacts": []},
                    {"schema_version": True, "artifacts": [entry("one.exe", 1)]},
                    dict(manifest(entry("one.exe", 1)), claim="verified")):
            with self.subTest(bad=bad):
                self.rejected(bad)

    def test_reuses_name_digest_and_size_validation(self):
        for bad in (
            manifest(entry("../private.exe", 1)),
            manifest(entry("one.exe", 1), entry("ONE.EXE", 2)),
            manifest(entry("one.exe", -1)),
            manifest(entry("one.exe", True)),
            manifest(entry("one.exe", 1, HASH.upper())),
            manifest(entry("one.exe", 2 * 1024**3 + 1)),
            manifest(*(entry(f"part{i}.bin", 2 * 1024**3) for i in range(5))),
        ):
            with self.subTest(bad=bad):
                self.rejected(bad)

    def test_rejects_oversized_manifest(self):
        self.rejected(b" " * (64 * 1024 + 1))


if __name__ == "__main__":
    unittest.main()
