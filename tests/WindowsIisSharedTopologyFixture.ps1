Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or
    $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
    $env:GITHUB_REPOSITORY -cne 'BlackWoodRiv/EnterpriseMachineInspector' -or
    $env:GITHUB_REF -cne 'refs/heads/main' -or
    $env:GITHUB_EVENT_NAME -cne 'push' -or
    $env:GITHUB_RUN_ATTEMPT -cne '1' -or
    $env:EMI_ONE_TIME_IIS_SCOPE -cne 'IIS-11-ACCEPT-02-v1' -or
    [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) {
    throw 'The first explicitly approved disposable GitHub-hosted run is required.'
}

function Assert-Fixture([bool] $Condition, [string] $Failure) {
    if (-not $Condition) { throw $Failure }
}

Import-Module ServerManager
if (-not (Get-WindowsFeature -Name Web-Server).Installed) {
    $result = Install-WindowsFeature -Name Web-Server
    Assert-Fixture ($result.Success -and [string]$result.RestartNeeded -eq 'No') 'The IIS role is not available without restart.'
}
$installed = (Get-WindowsFeature -Name Web-Server).Installed
Assert-Fixture $installed 'IIS role observation did not confirm installation.'
$assembly = Join-Path $env:windir 'System32\inetsrv\Microsoft.Web.Administration.dll'
[void][System.Reflection.Assembly]::LoadFrom($assembly)

$fixtureRoot = Join-Path $env:RUNNER_TEMP ('emi-iis-shared-topology-' + [guid]::NewGuid().ToString('N'))
[void](New-Item -Path $fixtureRoot -ItemType Directory)
$manager = $null
try {
    $config = Join-Path $fixtureRoot 'applicationHost.config'
    $shared = Join-Path $fixtureRoot 'inert-redirection.xml'
    $escaped = [System.Security.SecurityElement]::Escape($fixtureRoot)
    # Only the unregistered alternative configuration is opened by IIS. The redirection XML is never loaded by IIS.
    $topology = @"
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <configSections>
    <sectionGroup name="system.applicationHost">
      <section name="applicationPools" allowDefinition="AppHostOnly" />
      <section name="sites" allowDefinition="AppHostOnly" />
    </sectionGroup>
  </configSections>
  <system.applicationHost>
    <applicationPools><add name="EmiFixturePool" autoStart="false" /></applicationPools>
    <sites>
      <site name="EMI_IIS_FIXTURE_CANARY" id="1" serverAutoStart="false">
        <application path="/" applicationPool="EmiFixturePool">
          <virtualDirectory path="/" physicalPath="$escaped" />
          <virtualDirectory path="/assets" physicalPath="$escaped" />
        </application>
        <bindings><binding protocol="https" sslFlags="1" bindingInformation="*:49153:emi-fixture.invalid" /></bindings>
      </site>
    </sites>
  </system.applicationHost>
</configuration>
"@
    $redirection = '<configuration><configurationRedirection enabled="true" path="EMI_SHARE_TARGET_CANARY"/></configuration>'
    $utf8 = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText($config, $topology, $utf8)
    [System.IO.File]::WriteAllText($shared, $redirection, $utf8)
    $topologyHash = (Get-FileHash -LiteralPath $config -Algorithm SHA256).Hash
    $sharedHash = (Get-FileHash -LiteralPath $shared -Algorithm SHA256).Hash

    $manager = [Microsoft.Web.Administration.ServerManager]::new($config)
    Assert-Fixture ($manager.Sites.Count -eq 1) 'The alternate configuration did not yield exactly one synthetic site.'
    $site = $manager.Sites['EMI_IIS_FIXTURE_CANARY']
    Assert-Fixture ($null -ne $site -and -not $site.ServerAutoStart -and $site.Applications.Count -eq 1 -and
        $site.Bindings.Count -eq 1) 'The file did not have the expected inert topology.'
    $dirs = $site.Applications['/'].VirtualDirectories
    Assert-Fixture ($dirs.Count -eq 2 -and $null -ne $dirs['/'] -and $null -ne $dirs['/assets']) 'Virtual directory declarations were not independent.'
    $binding = $site.Bindings[0]
    $sni = [int]($binding.Protocol -ceq 'https' -and ([int]$binding.SslFlags -band 1) -eq 1 -and
        $binding.Host -ceq 'emi-fixture.invalid')
    Assert-Fixture ($sni -eq 1) 'The native binding did not confirm the inert SNI declaration.'

    $project = Join-Path $PSScriptRoot 'EMI.IisSharedTopology.WindowsFixture\EMI.IisSharedTopology.WindowsFixture.csproj'
    & dotnet run --project $project -c Release -- --from-isolated-evidence $([int]$installed) $($dirs.Count) $sni `
        $([Convert]::ToBase64String([IO.File]::ReadAllBytes($config))) `
        $([Convert]::ToBase64String([IO.File]::ReadAllBytes($shared)))
    Assert-Fixture ($LASTEXITCODE -eq 0) 'The standard scanner did not validate the independent fixture evidence.'
    Assert-Fixture ((Get-FileHash -LiteralPath $config -Algorithm SHA256).Hash -ceq $topologyHash -and
        (Get-FileHash -LiteralPath $shared -Algorithm SHA256).Hash -ceq $sharedHash) 'The synthetic files changed during inquiry.'
}
finally {
    try { if ($null -ne $manager) { $manager.Dispose() } }
    finally { Remove-Item -LiteralPath $fixtureRoot -Recurse -Force }
}
Assert-Fixture (-not (Test-Path -LiteralPath $fixtureRoot)) 'The approved synthetic directory was not removed.'
Write-Output 'EMI_IIS_SHARED_TOPOLOGY_ACCEPTANCE_PASSED'
