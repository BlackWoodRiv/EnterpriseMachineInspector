Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or
    $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
    $env:GITHUB_REPOSITORY -cne 'BlackWoodRiv/EnterpriseMachineInspector' -or
    $env:GITHUB_REF -cne 'refs/heads/main' -or $env:GITHUB_EVENT_NAME -cne 'push' -or
    $env:GITHUB_RUN_ATTEMPT -cne '1' -or
    $env:EMI_ONE_TIME_IIS_FOLDER_SCOPE -cne 'IIS-FOLDER-NATIVE-02-v1' -or
    [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) {
    throw 'The explicitly approved first disposable GitHub-hosted run is required.'
}

function Assert-Fixture([bool] $Condition, [string] $Failure) {
    if (-not $Condition) { throw $Failure }
}

$project = Join-Path $PSScriptRoot '../src/EMI.Console/EMI.Console.csproj'
$exe = Join-Path $PSScriptRoot '../src/EMI.Console/bin/Release/net10.0/emi.dll'
& dotnet build $project -c Release
Assert-Fixture ($LASTEXITCODE -eq 0) 'Could not build the scanner.'
$root = Join-Path $env:RUNNER_TEMP ('emi-folder-metadata-' + [guid]::NewGuid().ToString('N'))
[void](New-Item -Path $root -ItemType Directory)
$PSNativeCommandUseErrorActionPreference = $false
try {
    $app = Join-Path $root 'EMI_FIXTURE_APP_CANARY'
    $neighbor = Join-Path $root 'EMI_FIXTURE_NEIGHBOR_CANARY'
    [void](New-Item -Path $app -ItemType Directory)
    [void](New-Item -Path $neighbor -ItemType Directory)
    $config = New-Item -Path (Join-Path $app 'appsettings.FIXTURE_NAME_CANARY.json') -ItemType File
    $backup = New-Item -Path (Join-Path $neighbor 'FIXTURE_NAME_CANARY.bak') -ItemType File
    $configTime = $config.LastWriteTimeUtc
    $backupTime = $backup.LastWriteTimeUtc
    $result = & dotnet $exe scan --module 11 --iis-folder $app --iis-neighbor $neighbor --confirm-iis-metadata --output $root
    Assert-Fixture ($LASTEXITCODE -eq 1) 'The scoped scanner must return partial coverage, not an execution error.'
    $bundle = ($result | ConvertFrom-Json).output
    Assert-Fixture (-not [string]::IsNullOrWhiteSpace($bundle) -and
        [string]::Equals([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($bundle)), [IO.Path]::GetFullPath($root),
            [StringComparison]::OrdinalIgnoreCase)) 'The scanner did not write the isolated report.'
    $validated = & dotnet $exe validate --report $bundle
    Assert-Fixture ($LASTEXITCODE -eq 0 -and ($validated | ConvertFrom-Json).valid) 'The report bundle did not validate.'
    # Read only EMI-generated output. Never open either input file.
    $json = Get-Content -Raw -LiteralPath (Join-Path $bundle 'summary.json')
    $html = Get-Content -Raw -LiteralPath (Join-Path $bundle 'index.html')
    $runs = @((ConvertFrom-Json $json).runs)
    Assert-Fixture ($runs.Count -eq 1 -and $runs[0].collector.id -ceq '11') 'Unexpected module coverage.'
    $rows = $runs[0].result.observations
    function Read-Row([string] $Entity, [string] $Field) {
        $row = @($rows | Where-Object { $_.entity -ceq $Entity -and $_.field -ceq $Field })
        Assert-Fixture ($row.Count -eq 1) 'Expected exactly one normalized observation.'
        return $row[0].value
    }
    $first = 'iis.approvedMetadata.1'
    $second = 'iis.approvedMetadata.2'
    $correct = ((Read-Row $first 'folderRelation') -ceq 'ApplicationRoot' -and
        (Read-Row $second 'folderRelation') -ceq 'SeparatelyApprovedNeighbor' -and
        (Read-Row $first 'folderMetadataCoverage') -ceq 'Observed' -and
        (Read-Row $second 'folderMetadataCoverage') -ceq 'Observed' -and
        (Read-Row $first 'configurationMarkerCount') -eq 1 -and (Read-Row $second 'backupIndicatorCount') -eq 1 -and
        (Read-Row $first 'backupIndicatorCount') -eq 0 -and (Read-Row $second 'configurationMarkerCount') -eq 0)
    Assert-Fixture $correct 'The scanner did not distinguish the two metadata sources.'
    Assert-Fixture ($html.Contains('configurationMarkerCount') -and $html.Contains('backupIndicatorCount') -and
        ($json + $html) -cnotmatch 'EMI_FIXTURE_(?:APP|NEIGHBOR)_CANARY|FIXTURE_NAME_CANARY') 'The report exposed a fixture name.'
    $config.Refresh()
    $backup.Refresh()
    Assert-Fixture ($config.Length -eq 0 -and $backup.Length -eq 0 -and
        $config.LastWriteTimeUtc -eq $configTime -and $backup.LastWriteTimeUtc -eq $backupTime) 'Input metadata changed.'
    Write-Output 'EMI_SCOPED_IIS_FOLDER_REPORT_PASSED'
}
finally {
    Remove-Item -LiteralPath $root -Recurse -Force
}
Assert-Fixture (-not (Test-Path -LiteralPath $root)) 'The isolated fixtures were not cleaned up.'
Write-Output 'EMI_IIS_FOLDER_METADATA_ACCEPTANCE_PASSED'
