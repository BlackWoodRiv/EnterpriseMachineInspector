# Windows PowerShell is required by the IIS management assembly and ServerManager module.
# Never use ServerManager's default constructor, CommitChanges(), or a live site's log directory.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or
    $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
    $env:GITHUB_REPOSITORY -cne 'BlackWoodRiv/EnterpriseMachineInspector' -or
    $env:GITHUB_REF -cne 'refs/heads/main' -or
    [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) {
    throw 'This fixture is restricted to the approved disposable GitHub-hosted CI job on main.'
}

function Assert-Fixture([bool] $Condition, [string] $Failure) {
    if (-not $Condition) { throw $Failure }
}

Import-Module ServerManager
if (-not (Get-WindowsFeature -Name Web-Server).Installed) {
    $result = Install-WindowsFeature -Name Web-Server
    Assert-Fixture ($result.Success -and [string]$result.RestartNeeded -eq 'No') 'IIS role did not become available without restart.'
}
Assert-Fixture ((Get-WindowsFeature -Name Web-Server).Installed) 'IIS Web Server role is not installed.'
$dll = Join-Path $env:windir 'System32\inetsrv\Microsoft.Web.Administration.dll'
[void][System.Reflection.Assembly]::LoadFrom($dll)

$fixtureRoot = Join-Path $env:RUNNER_TEMP ('emi-iis-fixture-' + [guid]::NewGuid().ToString('N'))
[void](New-Item $fixtureRoot -ItemType Directory)
$manager = $null
try {
    $siteRoot = Join-Path $fixtureRoot 'site'
    $assetRoot = Join-Path $fixtureRoot 'assets'
    $logRoot = Join-Path $fixtureRoot 'logs'
    [void](New-Item -Path $siteRoot, $assetRoot, $logRoot -ItemType Directory)
    $config = Join-Path $fixtureRoot 'applicationHost.config'
    $logFile = Join-Path $logRoot 'u_ex261209.log'
    $sitePath = [System.Security.SecurityElement]::Escape($siteRoot)
    $assetPath = [System.Security.SecurityElement]::Escape($assetRoot)
    $logPath = [System.Security.SecurityElement]::Escape($logRoot)

    # This alternative file is never registered with IIS. The binding is inert.
    $xml = @"
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <configSections>
    <sectionGroup name="system.applicationHost">
      <section name="applicationPools" allowDefinition="AppHostOnly" />
      <section name="sites" allowDefinition="AppHostOnly" />
    </sectionGroup>
  </configSections>
  <system.applicationHost>
    <applicationPools>
      <add name="EmiFixturePool" autoStart="false" />
    </applicationPools>
    <sites>
      <site name="EmiFixtureSite" id="1" serverAutoStart="false">
        <application path="/" applicationPool="EmiFixturePool">
          <virtualDirectory path="/" physicalPath="$sitePath" />
          <virtualDirectory path="/assets" physicalPath="$assetPath" />
        </application>
        <bindings>
          <binding protocol="https" bindingInformation="127.0.0.1:49153:emi-fixture.invalid" sslFlags="1" />
        </bindings>
        <logFile logFormat="W3C" directory="$logPath" />
      </site>
    </sites>
  </system.applicationHost>
</configuration>
"@
    $logLines = @(
        '#Version: 1.0'
        '#Fields: date time cs-method cs-uri-stem sc-status'
        '2026-12-09 00:00:00 GET /emi-fixture 200'
    )
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($config, $xml, $utf8)
    [System.IO.File]::WriteAllLines($logFile, $logLines, $utf8)
    $beforeConfig = (Get-FileHash -LiteralPath $config -Algorithm SHA256).Hash
    $beforeLog = (Get-FileHash -LiteralPath $logFile -Algorithm SHA256).Hash

    $manager = [Microsoft.Web.Administration.ServerManager]::new($config)
    $configuration = $manager.GetApplicationHostConfiguration()
    $sites = $configuration.GetSection('system.applicationHost/sites').GetCollection()
    $pools = $configuration.GetSection('system.applicationHost/applicationPools').GetCollection()
    Assert-Fixture ($sites.Count -eq 1 -and $pools.Count -eq 1) 'Unexpected fixture site or pool count.'
    $site = $sites[0]
    $pool = $pools[0]
    $applications = $site.GetCollection()
    $bindings = $site.GetCollection('bindings')
    Assert-Fixture ($applications.Count -eq 1 -and $bindings.Count -eq 1) 'Unexpected fixture application or binding count.'
    $app = $applications[0]
    $directories = $app.GetCollection()
    Assert-Fixture ($directories.Count -eq 2) 'Expected root and assets virtual directories.'
    Assert-Fixture ($site['name'] -ceq 'EmiFixtureSite' -and -not [bool]$site['serverAutoStart']) 'Fixture site identity or inactive startup setting did not match.'
    Assert-Fixture ($pool['name'] -ceq 'EmiFixturePool' -and -not [bool]$pool['autoStart']) 'Fixture pool identity or inactive startup setting did not match.'
    Assert-Fixture ($app['path'] -ceq '/' -and $app['applicationPool'] -ceq $pool['name']) 'Application-to-pool assignment did not match.'
    Assert-Fixture ($directories[0]['path'] -ceq '/' -and $directories[0]['physicalPath'] -ceq $siteRoot) 'Root directory mapping did not match.'
    Assert-Fixture ($directories[1]['path'] -ceq '/assets' -and $directories[1]['physicalPath'] -ceq $assetRoot) 'Assets directory mapping did not match.'
    $binding = $bindings[0]
    Assert-Fixture ($binding['protocol'] -ceq 'https' -and ([int]$binding['sslFlags'] -band 1) -eq 1 -and $binding['bindingInformation'] -ceq '127.0.0.1:49153:emi-fixture.invalid') 'Configured HTTPS SNI flags or fixture host did not match.'
    $logSettings = $site.GetChildElement('logFile')
    # IIS exposes logFormat as an enum value, not necessarily the XML spelling.
    $nativeFormat = $logSettings['logFormat']
    Assert-Fixture ($null -ne $nativeFormat -and [Microsoft.Web.Administration.LogFormat]$nativeFormat -eq [Microsoft.Web.Administration.LogFormat]::W3c) 'Synthetic W3C log format did not match.'
    Assert-Fixture ($logSettings['directory'] -ceq $logRoot) 'The log directory did not match the owned fixture directory.'
    $lines = [System.IO.File]::ReadAllLines($logFile)
    Assert-Fixture ($lines.Count -eq 3 -and ($lines -join [char]10) -ceq ($logLines -join [char]10)) 'Synthetic W3C log did not match its predefined rows.'
    # Transmit only observations about the owned fixture, never IDs, names, paths, or log rows.
    $roleInstalled = (Get-WindowsFeature -Name Web-Server).Installed
    $hasHost = -not [string]::IsNullOrWhiteSpace(($binding['bindingInformation'] -split ':', 3)[2])
    $isHttps = $binding['protocol'] -ceq 'https'
    $sniEnabled = ([int]$binding['sslFlags'] -band 1) -eq 1
    $linkedPool = $app['applicationPool'] -ceq $pool['name']
    $supportedLog = [Microsoft.Web.Administration.LogFormat]$nativeFormat -eq [Microsoft.Web.Administration.LogFormat]::W3c
    $recordCount = @($lines | Where-Object { -not $_.StartsWith('#') }).Count
    $fixtureProject = Join-Path $PSScriptRoot 'EMI.IisEvidence.Fixtures\EMI.IisEvidence.Fixtures.csproj'
    & dotnet run --project $fixtureProject -c Release -- --hosted-observation $([int]$roleInstalled) $([int]$isHttps) $([int]$sniEnabled) $([int]$hasHost) $([int]$linkedPool) $directories.Count $([int]$supportedLog) $recordCount
    Assert-Fixture ($LASTEXITCODE -eq 0) 'EMI did not verify the normalized fixture observations.'
    Assert-Fixture ((Get-FileHash -LiteralPath $config -Algorithm SHA256).Hash -ceq $beforeConfig) 'Fixture IIS configuration changed during read.'
    Assert-Fixture ((Get-FileHash -LiteralPath $logFile -Algorithm SHA256).Hash -ceq $beforeLog) 'Fixture W3C file changed during read.'
}
finally {
    if ($null -ne $manager) { $manager.Dispose() }
    Remove-Item -LiteralPath $fixtureRoot -Recurse -Force
}
Write-Output 'EMI_DISPOSABLE_IIS_FIXTURE_PASSED: installed role, isolated site/pool/directory/SNI configuration and synthetic W3C log; hashes unchanged.'
