$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$root = $null
$junction = $null

try {
    $root = New-Item -ItemType Directory -Path (Join-Path ([System.IO.Path]::GetTempPath()) "EMI-boundary-$([guid]::NewGuid())")
    $approved = Join-Path $root.FullName 'approved'
    $outside = Join-Path $root.FullName 'outside'
    $null = New-Item -ItemType Directory -Path (Join-Path $approved 'ordinary\child') -Force
    $null = New-Item -ItemType Directory -Path (Join-Path $outside 'child') -Force
    $junction = New-Item -ItemType Junction -Path (Join-Path $approved 'junction') -Target $outside

    dotnet run --project tests/EMI.WindowsBoundarySmoke -c Release -- $root.FullName
    if ($LASTEXITCODE -ne 0) {
        throw "Windows directory boundary fixtures failed with exit code $LASTEXITCODE."
    }
}
finally {
    if ($junction) { [System.IO.Directory]::Delete($junction.FullName) }
    if ($root) { Remove-Item -LiteralPath $root.FullName -Recurse -Force }
}

exit 0
