param([string] $ApprovalToken = '')
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Not wired to any workflow. These checks are defense in depth, not owner approval.
if (-not $IsWindows -or $env:GITHUB_ACTIONS -cne 'true' -or
    $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
    $env:GITHUB_REPOSITORY -cne 'BlackWoodRiv/EnterpriseMachineInspector' -or
    $env:GITHUB_REF -cne 'refs/heads/main' -or $env:GITHUB_RUN_ATTEMPT -cne '1' -or
    $env:GITHUB_JOB -cne 'approved-task-folders' -or
    $env:GITHUB_WORKFLOW_REF -cne 'BlackWoodRiv/EnterpriseMachineInspector/.github/workflows/task-folders-approved-fixture.yml@refs/heads/main' -or
    $ApprovalToken -cne 'WIN-20-W100-068-one-shot-v1') {
    throw 'TaskFolderFixtureNotAuthorized'
}

# TaskFolder COM object: https://learn.microsoft.com/windows/win32/taskschd/taskfolder
$ownerName = 'EMI-CI-' + [Guid]::NewGuid().ToString('N')
$branchName = 'ApprovedBranch'
$leafName = 'ApprovedLeaf'
$service = $null
$schedulerRoot = $null
$owner = $null
$branch = $null
$leaf = $null
$cleanupFailed = $false

function Assert-OnlyChild([object] $Parent, [string] $ExpectedPath) {
    $children = $Parent.GetFolders(0)
    if ($children.Count -ne 1 -or $children.Item(1).Path -cne $ExpectedPath) {
        throw 'TaskFolderFixtureUnexpectedChild'
    }
}

try {
    $service = New-Object -ComObject 'Schedule.Service'
    $service.Connect()
    # Obtain the parent only to create our unique root: never enumerate the system root.
    $schedulerRoot = $service.GetFolder('\')
    $owner = $schedulerRoot.CreateFolder($ownerName)
    $branch = $owner.CreateFolder($branchName)
    $leaf = $branch.CreateFolder($leafName)
    $ownerPath = '\' + $ownerName
    $branchPath = $ownerPath + '\' + $branchName
    $leafPath = $branchPath + '\' + $leafName
    if ($owner.Path -cne $ownerPath -or $branch.Path -cne $branchPath -or $leaf.Path -cne $leafPath) {
        throw 'TaskFolderFixturePathMismatch'
    }
    Assert-OnlyChild -Parent $owner -ExpectedPath $branchPath
    Assert-OnlyChild -Parent $branch -ExpectedPath $leafPath
    if ($leaf.GetFolders(0).Count -ne 0) { throw 'TaskFolderFixtureLeafNotEmpty' }
}
finally {
    if ($null -ne $leaf) {
        try { $branch.DeleteFolder($leafName, 0) } catch { $cleanupFailed = $true }
    }
    if ($null -ne $branch) {
        try { $owner.DeleteFolder($branchName, 0) } catch { $cleanupFailed = $true }
    }
    if ($null -ne $owner) {
        try { $schedulerRoot.DeleteFolder($ownerName, 0) } catch { $cleanupFailed = $true }
    }
    if ($cleanupFailed) { throw 'TaskFolderFixtureCleanupFailed' }
}

Write-Output 'EMI_APPROVED_TASK_FOLDERS_PASSED'
