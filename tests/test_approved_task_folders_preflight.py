import re
import unittest
from pathlib import Path


class ApprovedTaskFoldersPreflight(unittest.TestCase):
    def setUp(self):
        self.repo = Path(__file__).resolve().parents[1]
        self.script = (self.repo / "tests/WindowsApprovedTaskFolders.ps1").read_text(encoding="utf-8")

    def test_native_entry_is_referenced_only_by_the_one_shot_job(self):
        guard, native = self.script.split("$service = New-Object", 1)
        for value in ("github-hosted", "refs/heads/main", "GITHUB_RUN_ATTEMPT", "approved-task-folders",
                      "WIN-20-W100-068-one-shot-v1", "TaskFolderFixtureNotAuthorized"):
            self.assertIn(value, guard)
        workflows = self.repo / ".github/workflows"
        references = [
            path for path in workflows.iterdir()
            if path.suffix in (".yaml", ".yml")
            and "WindowsApprovedTaskFolders.ps1" in path.read_text(encoding="utf-8")
        ]
        self.assertEqual([path.name for path in references], ["task-folders-approved-fixture.yml"])
        workflow = references[0].read_text(encoding="utf-8")
        self.assertIn("on:\n  push:\n    branches: [main]\n    paths:\n"
                      "      - '.github/workflows/task-folders-approved-fixture.yml'\n", workflow)
        self.assertNotRegex(workflow, r"(?m)^ +(?:workflow_dispatch|schedule|pull_request|workflow_call):")
        for value in ("github.repository == 'BlackWoodRiv/EnterpriseMachineInspector'",
                      "github.ref == 'refs/heads/main'", "github.run_attempt == '1'",
                      "startsWith(github.event.head_commit.message, 'WIN-20-W100-068B: Verify the three approved disposable Task Scheduler folders')",
                      "runs-on: windows-2022", "persist-credentials: false",
                      "shell: pwsh", "-ApprovalToken WIN-20-W100-068-one-shot-v1"):
            self.assertIn(value, workflow)
        self.assertRegex(workflow, r"github\.event\.before == '[0-9a-f]{40}'")
        self.assertEqual(workflow.count("WindowsApprovedTaskFolders.ps1"), 1)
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
