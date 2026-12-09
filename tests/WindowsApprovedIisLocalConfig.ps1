# The explicit alternative configuration is never registered or activated.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or
    $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
    $env:GITHUB_REPOSITORY -cne 'BlackWoodRiv/EnterpriseMachineInspector' -or
    $env:GITHUB_REF -cne 'refs/heads/main' -or
    $env:GITHUB_EVENT_NAME -cne 'push' -or
    $env:GITHUB_RUN_ATTEMPT -cne '1' -or
    $env:EMI_ONE_TIME_IIS_SCOPE -cne 'APP-11E-v1' -or
    [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) {
    throw 'The first approved disposable GitHub-hosted run is required.'
}

function Assert-Fixture([bool] $Condition, [string] $Failure) {
    if (-not $Condition) { throw $Failure }
}

Import-Module ServerManager
if (-not (Get-WindowsFeature -Name Web-Server).Installed) {
    $result = Install-WindowsFeature -Name Web-Server
    Assert-Fixture ($result.Success -and [string]$result.RestartNeeded -eq 'No') 'The IIS role did not become available without restart.'
}
$installed = (Get-WindowsFeature -Name Web-Server).Installed
Assert-Fixture $installed 'IIS role observation did not confirm installation.'
$assembly = Join-Path $env:windir 'System32\inetsrv\Microsoft.Web.Administration.dll'
[void][System.Reflection.Assembly]::LoadFrom($assembly)

$fixtureRoot = Join-Path $env:RUNNER_TEMP ('emi-iis-local-approval-' + [guid]::NewGuid().ToString('N'))
[void](New-Item -Path $fixtureRoot -ItemType Directory)
$manager = $null
try {
    $config = Join-Path $fixtureRoot 'applicationHost.config'
    $sitePath = Join-Path $fixtureRoot 'site'
    [void](New-Item -Path $sitePath -ItemType Directory)
    $escaped = [System.Security.SecurityElement]::Escape($sitePath)
    # No bindings, actual site registrations, log files or shared configuration.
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
      <add name="EmiApprovedFixturePool" autoStart="false" />
    </applicationPools>
    <sites>
      <site name="EmiApprovedFixtureSite" id="1">
        <application path="/" applicationPool="EmiApprovedFixturePool">
          <virtualDirectory path="/" physicalPath="$escaped" />
        </application>
      </site>
      <siteDefaults serverAutoStart="false" />
    </sites>
  </system.applicationHost>
</configuration>
"@
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($config, $xml, $utf8)
    $before = (Get-FileHash -LiteralPath $config -Algorithm SHA256).Hash
    $literal = ([xml]$xml).SelectSingleNode('/configuration/system.applicationHost/sites/site')
    $declared = $null -ne $literal -and -not $literal.HasAttribute('serverAutoStart')
    Assert-Fixture $declared 'The synthetic site must not override the setting under test.'

    $manager = [Microsoft.Web.Administration.ServerManager]::new($config)
    $configuration = $manager.GetApplicationHostConfiguration()
    $sitesSection = $configuration.GetSection('system.applicationHost/sites')
    $defaults = $sitesSection.GetChildElement('siteDefaults')
    $defaultDisabled = $null -ne $defaults['serverAutoStart'] -and -not [bool]$defaults['serverAutoStart']
    Assert-Fixture $defaultDisabled 'IIS did not return the configured synthetic default.'
    Assert-Fixture ($manager.Sites.Count -eq 1) 'The alternative configuration did not yield exactly one synthetic site.'
    $site = $manager.Sites[0]
    Assert-Fixture ($site.Name -ceq 'EmiApprovedFixtureSite' -and $site.Bindings.Count -eq 0) 'The synthetic site identity or inert scope did not match.'
    $effectiveDisabled = -not $site.ServerAutoStart
    Assert-Fixture $effectiveDisabled 'The native site value did not inherit the synthetic disabled default.'

    $project = Join-Path $PSScriptRoot 'EMI.IisLocalApproval.Fixtures\EMI.IisLocalApproval.Fixtures.csproj'
    & dotnet run --project $project -c Release -- --normalize-local $([int]$installed) $([int]$declared) $([int]$defaultDisabled) $([int]$effectiveDisabled)
    Assert-Fixture ($LASTEXITCODE -eq 0) 'The normalized local evidence did not reach a verified standard report.'
    Assert-Fixture ((Get-FileHash -LiteralPath $config -Algorithm SHA256).Hash -ceq $before) 'The synthetic configuration changed during read.'
}
finally {
    try {
        if ($null -ne $manager) { $manager.Dispose() }
    }
    finally {
        Remove-Item -LiteralPath $fixtureRoot -Recurse -Force
    }
}
Assert-Fixture (-not (Test-Path -LiteralPath $fixtureRoot)) 'The approved synthetic directory was not removed.'
Write-Output 'EMI_APPROVED_IIS_LOCAL_CONFIG_PASSED: native role, inherited configuration, report integrity, unmodified file, and cleanup.'
