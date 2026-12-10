import re
import unittest
from pathlib import Path


class ApprovedTaskFoldersPreflight(unittest.TestCase):
    def setUp(self):
        self.repo = Path(__file__).resolve().parents[1]
        self.script = (self.repo / "tests/WindowsApprovedTaskFolders.ps1").read_text(encoding="utf-8")

    def test_native_entry_is_guarded_and_not_referenced_by_any_job(self):
        guard, native = self.script.split("$service = New-Object", 1)
        for value in ("github-hosted", "refs/heads/main", "GITHUB_RUN_ATTEMPT", "approved-task-folders",
                      "WIN-20-W100-068-one-shot-v1", "TaskFolderFixtureNotAuthorized"):
            self.assertIn(value, guard)
        for path in (self.repo / ".github/workflows").iterdir():
            if path.suffix in (".yaml", ".yml"):
                self.assertNotIn("WindowsApprovedTaskFolders.ps1", path.read_text(encoding="utf-8"))
        self.assertTrue(native.startswith(" -ComObject 'Schedule.Service'"))

    def test_fixture_touches_only_three_owned_folders_and_never_opens_tasks(self):
        code = "\n".join(line for line in self.script.splitlines() if not line.lstrip().startswith("#"))
        self.assertEqual(re.findall(r"(\$\w+)\.CreateFolder\(", code), ["$schedulerRoot", "$owner", "$branch"])
        self.assertEqual(re.findall(r"(\$\w+)\.DeleteFolder\(", code), ["$branch", "$owner", "$schedulerRoot"])
        self.assertNotRegex(code, r"(?i)\.(?:GetTasks?|RegisterTask\w*|Run\w*|DeleteTask|SetSecurityDescriptor)\(")
        self.assertNotIn("$schedulerRoot.GetFolders", code)
        self.assertIn("$service.Connect()", code)
        self.assertIn("[Guid]::NewGuid()", code)
        self.assertLess(code.index("TaskFolderFixtureCleanupFailed"), code.index("EMI_APPROVED_TASK_FOLDERS_PASSED"))
