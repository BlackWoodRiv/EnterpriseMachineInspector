$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'The Windows firewall fixture must run only on a disposable hosted runner.'
}

# Only fixed selected fields from the effective profile provider. Do not query or change rules.
# https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallprofile
function Read-SelectedProfiles {
    Get-NetFirewallProfile -PolicyStore ActiveStore -Name Domain,Private,Public |
        Sort-Object Name | ForEach-Object {
            [ordered]@{
                profile = [string]$_.Name
                enabled = [string]$_.Enabled
                inbound = [string]$_.DefaultInboundAction
                outbound = [string]$_.DefaultOutboundAction
            }
        }
}

$before = @(Read-SelectedProfiles)
if ($before.Count -ne 3) { throw 'The hosted provider did not return all selected profiles.' }
$beforeJson = ConvertTo-Json -InputObject $before -Compress
$beforeJson | dotnet run --project tests/EMI.WindowsFirewallBoundarySmoke -c Release
if ($LASTEXITCODE -ne 0) { throw 'The selected firewall evidence fixture failed.' }

$after = @(Read-SelectedProfiles)
$afterJson = ConvertTo-Json -InputObject $after -Compress
if ($beforeJson -cne $afterJson) { throw 'Selected firewall policy changed during the fixture.' }

Write-Host 'Hosted Windows firewall profile boundary verified without policy modification.'
