# Inspect the actual manifest of a built executable without running or modifying it.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [string]$ManifestTool
)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) { throw 'Windows is required.' }
$exe = Get-Item -LiteralPath $Executable
if ($exe.PSIsContainer) { throw 'Expected a built executable.' }
if (-not $ManifestTool) {
    $kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
    $candidate = Get-ChildItem -LiteralPath $kits -Directory |
        Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
        Sort-Object { [version]$_.Name } -Descending |
        ForEach-Object { Join-Path $_.FullName 'x64\mt.exe' } |
        Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } |
        Select-Object -First 1
    if (-not $candidate) { throw 'Windows SDK manifest tool not found.' }
    $ManifestTool = $candidate
}
$tool = Get-Item -LiteralPath $ManifestTool
if ($tool.PSIsContainer -or $tool.Name -ne 'mt.exe') { throw 'Expected a trusted mt.exe.' }
$temp = New-Item -ItemType Directory -Path (Join-Path ([System.IO.Path]::GetTempPath()) "EMI-manifest-$([guid]::NewGuid())")
try {
    $manifestPath = Join-Path $temp.FullName 'application.manifest'
    & $tool.FullName '-nologo' "-inputresource:$($exe.FullName);#1" "-out:$manifestPath"
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        throw 'Embedded manifest extraction failed.'
    }
    $settings = [System.Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $settings.MaxCharactersInDocument = 65536
    $reader = [System.Xml.XmlReader]::Create($manifestPath, $settings)
    try {
        $manifest = [System.Xml.XmlDocument]::new()
        $manifest.XmlResolver = $null
        $manifest.Load($reader)
    } finally { $reader.Dispose() }
    $levels = $manifest.SelectNodes("//*[local-name()='requestedExecutionLevel' and namespace-uri()='urn:schemas-microsoft-com:asm.v3']")
    if ($levels.Count -ne 1 -or $levels[0].GetAttribute('level') -ne 'asInvoker' -or
        $levels[0].GetAttribute('uiAccess') -ne 'false') {
        throw 'Packaged executable does not declare exactly one asInvoker level with uiAccess disabled.'
    }
    Write-Output 'Packaged application manifest: asInvoker; uiAccess=false.'
} finally { Remove-Item -LiteralPath $temp.FullName -Recurse -Force }
