param([Parameter(Mandatory)][string]$Executable)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$root = $null
$stage = 'Create comparison fixture directory'

function New-OsSnapshot([string]$OutputParent) {
    $stdout = & $Executable scan --module 02 --output $OutputParent
    if ($LASTEXITCODE -ne 1) {
        throw "Expected a partial OS scan, got exit code $LASTEXITCODE."
    }
    $snapshot = $stdout | ConvertFrom-Json
    if ([System.IO.Path]::GetDirectoryName($snapshot.output) -ne $OutputParent) {
        throw 'The scan did not write to the owned fixture directory.'
    }
    return $snapshot
}

try {
    $root = New-Item -ItemType Directory -Path (Join-Path ([System.IO.Path]::GetTempPath()) "EMI-compare-$([guid]::NewGuid())")

    $stage = 'Generate two private OS reports'
    $baseline = New-OsSnapshot $root.FullName
    $current = New-OsSnapshot $root.FullName
    if ($baseline.output -eq $current.output -or $baseline.scanId -eq $current.scanId) {
        throw 'The two scans did not create distinct report bundles.'
    }

    $stage = 'Compare verified Windows reports'
    $stdout = & $Executable compare --baseline $baseline.output --current $current.output --confirm-same-machine
    if ($LASTEXITCODE -ne 0) {
        throw "Comparison failed with exit code $LASTEXITCODE."
    }
    $comparison = $stdout | ConvertFrom-Json
    $fields = $comparison.changes.fields
    $version = $fields | Where-Object { $_.key.moduleId -eq '02' -and $_.key.field -eq 'version' }
    if ($comparison.code -ne 'Eligible' -or
        $comparison.changes.baselineScanId -ne $baseline.scanId -or
        $comparison.changes.currentScanId -ne $current.scanId -or
        $comparison.changes.classification -ne 'Internal' -or
        $version.change -ne 'Unchanged' -or
        ($fields | Where-Object { $_.key.field -in @('uptime', 'estimatedBootTimeUtc') })) {
        throw 'Comparison did not preserve scan identity and stable OS evidence.'
    }

    $stage = 'Reject changed Windows comparison input'
    Add-Content -LiteralPath (Join-Path $current.output 'index.html') -Value 'Windows comparison smoke fixture'
    $stdout = & $Executable compare --baseline $baseline.output --current $current.output --confirm-same-machine
    if ($LASTEXITCODE -ne 4) {
        throw "Expected comparison to reject the changed report, got exit code $LASTEXITCODE."
    }
    $rejected = $stdout | ConvertFrom-Json
    if ($rejected.code -ne 'ArtifactSizeMismatch' -or $rejected.failedInput -ne 'Current' -or $rejected.changes) {
        throw 'Comparison did not attribute the invalid input to the current bundle.'
    }
}
catch {
    $diagnostic = '{0} failed at script line {1}. Last native exit code {2}.' -f
        $stage, $_.InvocationInfo.ScriptLineNumber, $LASTEXITCODE
    Write-Host "::error title=EMI Windows comparison smoke::$diagnostic"
    throw
}
finally {
    if ($root) { Remove-Item -LiteralPath $root.FullName -Recurse -Force }
}

exit 0
