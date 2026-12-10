Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or
    $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
    $env:GITHUB_REPOSITORY -cne 'BlackWoodRiv/EnterpriseMachineInspector' -or
    $env:GITHUB_REF -cne 'refs/heads/main' -or $env:GITHUB_EVENT_NAME -cne 'push' -or
    $env:GITHUB_RUN_ATTEMPT -cne '1' -or
    $env:EMI_ONE_TIME_IIS_CONTENT_SCOPE -cne 'IIS-CONFIG-CONTENT-02-v1' -or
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
$root = Join-Path $env:RUNNER_TEMP ('emi-iis-config-content-' + [guid]::NewGuid().ToString('N'))
[void](New-Item -Path $root -ItemType Directory)
$PSNativeCommandUseErrorActionPreference = $false
try {
    $app = Join-Path $root 'EMI_CONTENT_APP_CANARY'
    [void](New-Item -Path $app -ItemType Directory)
    $utf8 = [System.Text.UTF8Encoding]::new($false)
    $xmlFile = Join-Path $app 'web.config'
    $jsonFile = Join-Path $app 'appsettings.json'
    [IO.File]::WriteAllText($xmlFile, '<configuration><system.web><compilation debug="true"/></system.web></configuration>', $utf8)
    [IO.File]::WriteAllText($jsonFile, '{"Logging":{"LogLevel":{"Default":"Warning"}}}', $utf8)
    $xmlBefore = Get-Item -LiteralPath $xmlFile
    $jsonBefore = Get-Item -LiteralPath $jsonFile
    $xmlLength = $xmlBefore.Length
    $jsonLength = $jsonBefore.Length
    $xmlTime = $xmlBefore.LastWriteTimeUtc
    $jsonTime = $jsonBefore.LastWriteTimeUtc

    $result = & dotnet $exe scan --module 11 --iis-folder $app --confirm-iis-metadata --confirm-iis-config-content --output $root
    Assert-Fixture ($LASTEXITCODE -eq 1) 'The scoped scanner must return partial coverage, not an execution error.'
    $bundle = ($result | ConvertFrom-Json).output
    Assert-Fixture (-not [string]::IsNullOrWhiteSpace($bundle) -and
        [string]::Equals([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($bundle)), [IO.Path]::GetFullPath($root),
            [StringComparison]::OrdinalIgnoreCase)) 'The scanner did not write the isolated report.'
    $validated = & dotnet $exe validate --report $bundle
    Assert-Fixture ($LASTEXITCODE -eq 0 -and ($validated | ConvertFrom-Json).valid) 'The report bundle did not validate.'
    $jsonOutput = Get-Content -Raw -LiteralPath (Join-Path $bundle 'summary.json')
    $html = Get-Content -Raw -LiteralPath (Join-Path $bundle 'index.html')
    $runs = @((ConvertFrom-Json $jsonOutput).runs)
    Assert-Fixture ($runs.Count -eq 1 -and $runs[0].collector.id -ceq '11') 'Unexpected module coverage.'
    $rows = $runs[0].result.observations
    function Read-Row([string] $Field) {
        $row = @($rows | Where-Object { $_.entity -ceq 'iis.approvedMetadata.1' -and $_.field -ceq $Field })
        Assert-Fixture ($row.Count -eq 1) 'Expected exactly one normalized observation.'
        return $row[0].value
    }
    $correct = ((Read-Row 'folderMetadataCoverage') -ceq 'Observed' -and
        (Read-Row 'webConfigDebugCoverage') -ceq 'Declared' -and
        (Read-Row 'appSettingsLoggingCoverage') -ceq 'Declared' -and
        (Read-Row 'declaredCompilationDebug') -is [bool] -and (Read-Row 'declaredCompilationDebug') -eq $true -and
        (Read-Row 'declaredDefaultLogLevel') -ceq 'Warning')
    Assert-Fixture $correct 'The native scanner did not produce both recognized declarations.'
    Assert-Fixture ($html.Contains('declaredCompilationDebug') -and $html.Contains('declaredDefaultLogLevel') -and
        ($jsonOutput + $html) -cnotmatch 'EMI_CONTENT_APP_CANARY|&lt;compilation|ConnectionStrings') 'The report exposed raw inputs.'
    $xmlBefore.Refresh()
    $jsonBefore.Refresh()
    Assert-Fixture ($xmlBefore.Length -eq $xmlLength -and $jsonBefore.Length -eq $jsonLength -and
        $xmlBefore.LastWriteTimeUtc -eq $xmlTime -and $jsonBefore.LastWriteTimeUtc -eq $jsonTime) 'Input metadata changed.'
    Write-Output 'EMI_SCOPED_IIS_CONFIG_REPORT_PASSED'
}
finally {
    Remove-Item -LiteralPath $root -Recurse -Force
}
Assert-Fixture (-not (Test-Path -LiteralPath $root)) 'The isolated fixtures were not cleaned up.'
Write-Output 'EMI_IIS_CONFIG_CONTENT_ACCEPTANCE_PASSED'
