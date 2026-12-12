# Run from an already authorized Windows account. Never creates or elevates an account.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][ValidateSet('Standard', 'Elevated', 'BuiltinService')][string]$ExpectedContext,
    [Parameter(Mandatory)][string]$OutputRoot
)
$ErrorActionPreference = 'Stop'
if (-not $IsWindows -and $PSVersionTable.PSEdition -eq 'Core') { throw 'Windows is required.' }
$exe = Get-Item -LiteralPath $Executable
$root = Get-Item -LiteralPath $OutputRoot
if ($exe.PSIsContainer -or -not $root.PSIsContainer) { throw 'Expected an executable and existing output directory.' }

$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
    $admin = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    $service = $identity.User.Value -in @('S-1-5-18', 'S-1-5-19', 'S-1-5-20')
    $expectedCategory = if ($identity.User.Value -eq 'S-1-5-18') { 'System' }
        elseif ($service) { 'Service' } else { 'OtherAccount' }
    if (($ExpectedContext -eq 'Standard' -and ($admin -or $service)) -or
        ($ExpectedContext -eq 'Elevated' -and (-not $admin -or $service)) -or
        ($ExpectedContext -eq 'BuiltinService' -and -not $service)) {
        throw 'Caller does not match the selected execution context.'
    }
} finally { $identity.Dispose() }

$stdout = & $exe.FullName scan --module 01 --output $root.FullName
if ($LASTEXITCODE -notin @(0, 1)) { throw "Scan failed: $LASTEXITCODE" }
$result = $stdout | ConvertFrom-Json
$report = Get-Content -LiteralPath (Join-Path $result.output 'summary.json') -Raw | ConvertFrom-Json
$runs = @($report.runs)
if ($runs.Count -ne 1 -or $runs[0].collector.id -ne '01') { throw 'Unexpected scan scope.' }
$rows = @($runs[0].result.observations)
function Get-ObservedValue([string]$Entity, [string]$Field) {
    $matches = @($rows | Where-Object { $_.entity -eq $Entity -and $_.field -eq $Field })
    if ($matches.Count -ne 1 -or $matches[0].valueStatus -ne 'Present') {
        throw "Missing or ambiguous observation: $Field"
    }
    return $matches[0].value
}
$reportedAdmin = Get-ObservedValue 'process' 'effectiveAdministrator'
$elevated = Get-ObservedValue 'process' 'isElevated'
$type = Get-ObservedValue 'process' 'elevationType'
if ($reportedAdmin -isnot [bool] -or $reportedAdmin -ne $admin -or $elevated -isnot [bool] -or
    $type -notin @('Default', 'Full', 'Limited')) { throw 'Token evidence differs from caller role or is invalid.' }
if (($ExpectedContext -eq 'Standard' -and $elevated) -or
    ($ExpectedContext -eq 'Elevated' -and -not $elevated)) {
    throw 'Observed elevation did not match selected context.'
}
$category = Get-ObservedValue 'execution:localContext' 'accountCategory'
if ($category -ne $expectedCategory) { throw 'Reported account category differs from the caller category.' }
[pscustomobject]@{ context = $ExpectedContext; effectiveAdministrator = $reportedAdmin;
    isElevated = $elevated; elevationType = $type; accountCategory = $category; status = 'Passed' } | ConvertTo-Json -Compress
