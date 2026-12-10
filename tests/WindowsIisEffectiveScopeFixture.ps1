Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or
    $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
    $env:GITHUB_REPOSITORY -cne 'BlackWoodRiv/EnterpriseMachineInspector' -or
    $env:GITHUB_REF -cne 'refs/heads/main' -or
    $env:GITHUB_EVENT_NAME -cne 'push' -or
    $env:GITHUB_RUN_ATTEMPT -cne '1' -or
    $env:EMI_ONE_TIME_IIS_SCOPE -cne 'IIS-11-ACCEPT-01-v1' -or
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

$fixtureRoot = Join-Path $env:RUNNER_TEMP ('emi-iis-effective-scope-' + [guid]::NewGuid().ToString('N'))
[void](New-Item -Path $fixtureRoot -ItemType Directory)
$manager = $null
try {
    $config = Join-Path $fixtureRoot 'applicationHost.config'
    $escaped = [System.Security.SecurityElement]::Escape($fixtureRoot)
    # This file is never registered: no bindings, real site discovery, shared settings or CommitChanges.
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
    <applicationPools><add name="EmiFixturePool" autoStart="false" /></applicationPools>
    <sites>
      <site name="EmiInherits" id="1">
        <application path="/" applicationPool="EmiFixturePool">
          <virtualDirectory path="/" physicalPath="$escaped" />
        </application>
      </site>
      <site name="EmiOverrides" id="2" serverAutoStart="true">
        <application path="/" applicationPool="EmiFixturePool">
          <virtualDirectory path="/" physicalPath="$escaped" />
        </application>
      </site>
      <siteDefaults serverAutoStart="false" />
    </sites>
  </system.applicationHost>
</configuration>
"@
    [System.IO.File]::WriteAllText($config, $xml, [System.Text.UTF8Encoding]::new($false))
    $before = (Get-FileHash -LiteralPath $config -Algorithm SHA256).Hash
    $literal = [xml]$xml
    $inheritedDeclaration = $literal.SelectSingleNode('/configuration/system.applicationHost/sites/site[@name="EmiInherits"]')
    $overrideDeclaration = $literal.SelectSingleNode('/configuration/system.applicationHost/sites/site[@name="EmiOverrides"]')
    $explicitInInherited = [int]($inheritedDeclaration.HasAttribute('serverAutoStart'))
    $explicitValue = [int]($overrideDeclaration.GetAttribute('serverAutoStart') -ceq 'true')
    Assert-Fixture ($explicitInInherited -eq 0 -and $explicitValue -eq 1) 'Synthetic declarations do not match.'

    $manager = [Microsoft.Web.Administration.ServerManager]::new($config)
    $configuration = $manager.GetApplicationHostConfiguration()
    $sitesSection = $configuration.GetSection('system.applicationHost/sites')
    $defaults = $sitesSection.GetChildElement('siteDefaults')
    $defaultValue = [int][bool]$defaults['serverAutoStart']
    Assert-Fixture ($manager.Sites.Count -eq 2) 'The alternative configuration did not yield precisely the two synthetic sites.'
    $inherited = $manager.Sites['EmiInherits']
    $overridden = $manager.Sites['EmiOverrides']
    Assert-Fixture ($null -ne $inherited -and $null -ne $overridden -and
        $inherited.Bindings.Count -eq 0 -and $overridden.Bindings.Count -eq 0) 'Synthetic site identities or inert scope mismatch.'
    $effectiveInherited = [int]$inherited.ServerAutoStart
    $effectiveOverride = [int]$overridden.ServerAutoStart
    Assert-Fixture ($defaultValue -eq 0 -and $effectiveInherited -eq 0 -and $effectiveOverride -eq 1) 'Native effective values did not agree.'

    $project = Join-Path $PSScriptRoot 'EMI.IisEffectiveScope.WindowsFixture\EMI.IisEffectiveScope.WindowsFixture.csproj'
    & dotnet run --project $project -c Release -- --from-isolated-evidence $([int]$installed) $explicitInInherited $defaultValue $effectiveInherited $explicitValue $effectiveOverride
    Assert-Fixture ($LASTEXITCODE -eq 0) 'The standard scanner did not report normalized isolated IIS observations.'
    Assert-Fixture ((Get-FileHash -LiteralPath $config -Algorithm SHA256).Hash -ceq $before) 'The synthetic file changed during inquiry.'
}
finally {
    try { if ($null -ne $manager) { $manager.Dispose() } }
    finally { Remove-Item -LiteralPath $fixtureRoot -Recurse -Force }
}
Assert-Fixture (-not (Test-Path -LiteralPath $fixtureRoot)) 'The approved synthetic directory was not removed.'
Write-Output 'EMI_IIS_EFFECTIVE_SCOPE_ACCEPTANCE_PASSED'
