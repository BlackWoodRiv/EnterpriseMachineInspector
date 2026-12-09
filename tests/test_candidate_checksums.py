import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TOOL = Path(__file__).resolve().parents[1] / "tools" / "candidate_checksums.py"


class CandidateChecksumTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        (self.directory / "emi.exe").write_bytes(b"synthetic release binary")
        (self.directory / "notes.txt").write_bytes(b"")

    def cli(self, command, *args, data=b"", directory=None):
        return subprocess.run(
            [sys.executable, str(TOOL), command, "--directory", str(directory or self.directory), *args],
            input=data, capture_output=True, check=False,
        )

    def assert_rejected(self, result, code=2):
        self.assertEqual(result.returncode, code)
        self.assertEqual(result.stdout, b"")
        self.assertNotIn(str(self.directory).encode(), result.stderr)

    def test_create_and_verify_end_to_end_and_stable_order(self):
        created = self.cli("create", "notes.txt", "emi.exe")
        self.assertEqual(created.returncode, 0)
        self.assertEqual(created.stdout, self.cli("create", "emi.exe", "notes.txt").stdout)
        document = json.loads(created.stdout)
        self.assertEqual(document["schema_version"], 1)
        self.assertEqual([x["name"] for x in document["artifacts"]], ["emi.exe", "notes.txt"])
        self.assertEqual(document["artifacts"][0], {
            "name": "emi.exe", "size": len(b"synthetic release binary"),
            "sha256": hashlib.sha256(b"synthetic release binary").hexdigest(),
        })
        result = self.cli("verify", data=created.stdout)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), {"verified": 2})

    def test_equal_size_tampering_is_rejected(self):
        created = self.cli("create", "emi.exe")
        (self.directory / "emi.exe").write_bytes(b"X" * len(b"synthetic release binary"))
        self.assert_rejected(self.cli("verify", data=created.stdout), 1)

    def test_unsafe_duplicate_or_missing_names_are_rejected(self):
        for names in [("../outside.bin",), ("nested/emi.exe",), ("nested\\emi.exe",),
                      ("CON.txt",), ("emi.exe.",), ("*.exe",), ("missing.exe",),
                      ("emi.exe", "EMI.EXE"), ("notes.txt", "notes.txt")]:
            with self.subTest(names=names):
                self.assert_rejected(self.cli("create", *names))

    def test_invalid_manifest_is_rejected_before_output(self):
        digest = hashlib.sha256(b"").hexdigest()
        valid_entry = {"name": "notes.txt", "size": 0, "sha256": digest}
        invalid = [
            {"schema_version": True, "artifacts": [valid_entry]},
            {"schema_version": 1, "artifacts": [dict(valid_entry, name="../notes.txt")]},
            {"schema_version": 1, "artifacts": [dict(valid_entry, size=False)]},
            {"schema_version": 1, "artifacts": [dict(valid_entry, size=2**31 + 1)]},
            {"schema_version": 1, "artifacts": [dict(valid_entry, sha256="x" * 64)]},
            {"schema_version": 1, "artifacts": [valid_entry, valid_entry]},
            {"schema_version": 1, "artifacts": [dict(valid_entry, other="unexpected")]},
        ]
        for data in invalid:
            with self.subTest(data=data):
                self.assert_rejected(self.cli("verify", data=json.dumps(data).encode()))
        self.assert_rejected(self.cli("verify", data=b'{"schema_version":1,"schema_version":1}'))
        self.assert_rejected(self.cli("verify", data=b" " * (64 * 1024 + 1)))

    def test_directory_entry_is_rejected(self):
        (self.directory / "subdir").mkdir()
        self.assert_rejected(self.cli("create", "subdir"))

    def test_symlink_entry_and_directory_are_rejected(self):
        try:
            (self.directory / "linked.exe").symlink_to(self.directory / "emi.exe")
            (self.directory / "linked-dir").symlink_to(self.directory, target_is_directory=True)
        except (NotImplementedError, OSError):
            self.skipTest("symlinks unavailable")
        self.assert_rejected(self.cli("create", "linked.exe"))
        created = self.cli("create", "emi.exe")
        document = json.loads(created.stdout)
        document["artifacts"][0]["name"] = "linked.exe"
        self.assert_rejected(self.cli("verify", data=json.dumps(document).encode()))
        self.assert_rejected(self.cli("create", "emi.exe", directory=self.directory / "linked-dir"))


if __name__ == "__main__":
    unittest.main()
