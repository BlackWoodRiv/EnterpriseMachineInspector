param([Parameter(Mandatory)][string]$Executable)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$root = New-Item -ItemType Directory -Path (Join-Path ([System.IO.Path]::GetTempPath()) "EMI-task-$([guid]::NewGuid())")
try {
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
}
finally {
    Remove-Item -LiteralPath $root.FullName -Recurse -Force
}

exit 0
