param([Parameter(Mandatory)][string]$Executable)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$root = New-Item -ItemType Directory -Path (Join-Path ([System.IO.Path]::GetTempPath()) "EMI-task-$([guid]::NewGuid())")
$fixtureName = $null
$taskRoot = [string][char]92
try {
    if ($env:GITHUB_ACTIONS -eq 'true' -and $env:RUNNER_ENVIRONMENT -eq 'github-hosted') {
        # Only the disposable hosted VM registers this synthetic fixture. It has no trigger,
        # is disabled from creation, and is never started.
        $fixtureName = "EMI-Disabled-Hidden-$([guid]::NewGuid().ToString('N'))"
        $settings = New-ScheduledTaskSettingsSet -Disable -Hidden
        $action = New-ScheduledTaskAction -Execute $env:ComSpec -Argument '/d /c exit 0'
        Register-ScheduledTask -TaskName $fixtureName -TaskPath $taskRoot -Action $action -Settings $settings | Out-Null
        $fixtureBefore = Get-ScheduledTask -TaskPath $taskRoot -TaskName $fixtureName
        $infoBefore = Get-ScheduledTaskInfo -TaskPath $taskRoot -TaskName $fixtureName
        if ($fixtureBefore.Settings.Enabled -ne $false -or $fixtureBefore.Settings.Hidden -ne $true -or
            @($fixtureBefore.Triggers | Where-Object { $null -ne $_ }).Count -ne 0) {
            throw 'The hosted scheduled-task fixture was not disabled, hidden and trigger-free.'
        }
    }

    $stdout = & $Executable scan --module 20 --output $root.FullName
    if ($LASTEXITCODE -ne 1) { throw 'Expected a partial local scheduled-task scan.' }
    $output = $stdout | ConvertFrom-Json
    $report = Get-Content -Raw (Join-Path $output.output 'summary.json') | ConvertFrom-Json
    $run = $report.runs[0]
    $tasks = $run.result.observations
    $rootCount = $tasks | Where-Object { $_.entity -eq 'TaskScheduler:LocalMachine/\' -and $_.field -eq 'observedTaskCount' }
    if ($run.collector.id -ne '20' -or $run.result.status -ne 'Partial' -or $rootCount.valueStatus -ne 'Present') {
        throw 'EMI could not read the local Task Scheduler root.'
    }

    $knownTask = Get-ScheduledTask -TaskPath '\Microsoft\Windows\Defrag\' -TaskName 'ScheduledDefrag' -ErrorAction SilentlyContinue
    if ($knownTask) {
        $path = $tasks | Where-Object { $_.field -eq 'path' -and $_.value -eq ($knownTask.TaskPath + $knownTask.TaskName) }
        if (!$path -or $path.classification -ne 'Restricted') {
            throw 'The known local task was absent or its path was not classified.'
        }
    }
    if ($fixtureName) {
        $fixtureEntity = "task:$($taskRoot)$fixtureName"
        $fixtureRows = @($tasks | Where-Object { $_.entity -eq $fixtureEntity })
        $fixtureEnabled = $fixtureRows | Where-Object { $_.field -eq 'enabled' }
        $fixtureState = $fixtureRows | Where-Object { $_.field -eq 'stateCode' }
        $fixtureCode = $fixtureRows | Where-Object { $_.field -eq 'lastTaskResultCode' }
        $fixtureKind = $fixtureRows | Where-Object { $_.field -eq 'lastTaskResultKind' }
        $fixtureAfter = Get-ScheduledTask -TaskPath $taskRoot -TaskName $fixtureName
        $infoAfter = Get-ScheduledTaskInfo -TaskPath $taskRoot -TaskName $fixtureName
        $numericResult = [uint32]$infoBefore.LastTaskResult
        $kind = if ($numericResult -eq 0x00041303) { 'TaskHasNotRun' } else { 'ReportedCode' }
        if ($fixtureEnabled.value -ne $false -or $fixtureState.value -ne 1 -or
            $fixtureCode.valueStatus -ne 'Present' -or $fixtureCode.value -ne $numericResult -or
            $fixtureKind.value -ne $kind -or
            @($fixtureRows | Where-Object { $_.classification -ne 'Restricted' }).Count -ne 0) {
            throw 'The disabled hidden fixture or its numeric result was not preserved.'
        }
        if ($fixtureAfter.Settings.Enabled -ne $false -or $fixtureAfter.Settings.Hidden -ne $true -or
            $infoAfter.LastRunTime -ne $infoBefore.LastRunTime -or
            $infoAfter.LastTaskResult -ne $infoBefore.LastTaskResult) {
            throw 'The report run unexpectedly changed the hosted fixture state or execution evidence.'
        }
        Write-Host 'Disabled hidden hosted task and numeric result verified without launching it.'
    }
}
finally {
    try {
        if ($fixtureName -and (Get-ScheduledTask -TaskPath $taskRoot -TaskName $fixtureName -ErrorAction SilentlyContinue)) {
            Unregister-ScheduledTask -TaskPath $taskRoot -TaskName $fixtureName -Confirm:$false
        }
    }
    finally {
        Remove-Item -LiteralPath $root.FullName -Recurse -Force
    }
}

exit 0
