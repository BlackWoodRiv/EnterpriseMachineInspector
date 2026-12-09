# Windows PowerShell supplies the classic custom event log provisioning commands.
# Native reads below use EventLogReader; no event message or payload is rendered.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or
    $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
    $env:GITHUB_REPOSITORY -cne 'BlackWoodRiv/EnterpriseMachineInspector' -or
    $env:GITHUB_REF -cne 'refs/heads/main') {
    throw 'This fixture is restricted to the approved disposable GitHub-hosted CI job on main.'
}

function Assert-Fixture([bool] $Condition, [string] $Failure) {
    if (-not $Condition) { throw $Failure }
}

# The first eight characters of a classic channel name must be unique.
$suffix = [guid]::NewGuid().ToString('N')
$channel = 'E' + $suffix.Substring(0, 7)
$source = 'EmiFixture' + $suffix
Assert-Fixture (-not [System.Diagnostics.EventLog]::Exists($channel)) 'Fixture channel name already exists.'
Assert-Fixture (-not [System.Diagnostics.EventLog]::SourceExists($source)) 'Fixture event source already exists.'

function Read-FixtureRows([string] $XPath) {
    $query = [System.Diagnostics.Eventing.Reader.EventLogQuery]::new(
        $channel, [System.Diagnostics.Eventing.Reader.PathType]::LogName, $XPath)
    $reader = [System.Diagnostics.Eventing.Reader.EventLogReader]::new($query)
    try {
        $count = 0
        while ($null -ne ($entry = $reader.ReadEvent())) {
            try {
                if (++$count -gt 3 -or $entry.ProviderName -cne $source) {
                    throw 'Unexpected record in the isolated fixture channel.'
                }
                [pscustomobject]@{
                    Id = $entry.Id
                    Level = $entry.Level
                    RecordId = $entry.RecordId
                    Utc = $entry.TimeCreated.ToUniversalTime()
                }
            }
            finally { $entry.Dispose() }
        }
    }
    finally { $reader.Dispose() }
}

function Set-FixtureChannelAccess([string] $Sddl) {
    $ownedConfig = [System.Diagnostics.Eventing.Reader.EventLogConfiguration]::new($channel)
    try {
        $ownedConfig.SecurityDescriptor = $Sddl
        $ownedConfig.SaveChanges()
    }
    finally { $ownedConfig.Dispose() }
}

$created = $false
$restorationRequired = $false
$original = $null
try {
    New-EventLog -LogName $channel -Source $source
    $created = $true
    Assert-Fixture ([System.Diagnostics.EventLog]::LogNameFromSourceName($source, '.') -ieq $channel) 'Synthetic source is not registered to the owned channel.'
    Write-EventLog -LogName $channel -Source $source -EntryType Warning -EventId 301 -Message 'Synthetic lower boundary'
    Start-Sleep -Milliseconds 1200
    Write-EventLog -LogName $channel -Source $source -EntryType Information -EventId 302 -Message 'Synthetic excluded level'
    Start-Sleep -Milliseconds 1200
    Write-EventLog -LogName $channel -Source $source -EntryType Error -EventId 303 -Message 'Synthetic upper boundary'

    $before = @(Read-FixtureRows '*')
    Assert-Fixture ($before.Count -eq 3) 'Expected exactly three synthetic events.'
    $lower = $before | Where-Object Id -eq 301
    $middle = $before | Where-Object Id -eq 302
    $upper = $before | Where-Object Id -eq 303
    Assert-Fixture ($lower.Level -eq 3 -and $middle.Level -eq 4 -and $upper.Level -eq 2) 'Synthetic event levels did not match.'
    Assert-Fixture ($lower.Utc -lt $middle.Utc -and $middle.Utc -lt $upper.Utc) 'UTC fixture timestamps are not distinct and ordered.'
    $format = "yyyy-MM-ddTHH:mm:ss.fffffff'Z'"
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $start = $lower.Utc.ToString($format, $culture)
    $end = $upper.Utc.ToString($format, $culture)

    # The half-open UTC window includes its lower endpoint, retains its inner record,
    # and excludes the exact upper endpoint. The second query excludes information.
    $time = "TimeCreated[@SystemTime >= '$start' and @SystemTime < '$end']"
    $window = @(Read-FixtureRows "*[System[$time]]")
    Assert-Fixture ((($window.Id | Sort-Object) -join ',') -ceq '301,302') 'Native UTC boundary selection did not match.'
    $select = "*[System[(Level = 2 or Level = 3) and $time]]"
    $filtered = @(Read-FixtureRows $select)
    Assert-Fixture ($filtered.Count -eq 1 -and $filtered[0].Id -eq 301) 'Native level exclusion did not match.'

    # Pass only the exact synthetic UTC endpoints to the fixture probe.
    $probe = Join-Path $PSScriptRoot 'EMI.EventQueryProbe\bin\Release\net10.0\EMI.EventQueryProbe.dll'
    $generated = @(& dotnet $probe $start $end)
    Assert-Fixture ($LASTEXITCODE -eq 0 -and $generated.Count -eq 1) 'The EMI probe did not emit one predicate.'
    $applicationFiltered = @(Read-FixtureRows $generated[0])
    Assert-Fixture ($applicationFiltered.Count -eq 1 -and
        $applicationFiltered[0].RecordId -eq $filtered[0].RecordId) 'The EMI query did not match the independent native oracle.'

    # Only the approved matched record's scalar metadata enters the probe.
    # The probe simulates a formatting error without requesting any message.
    $observed = $applicationFiltered[0]
    $projection = @(& dotnet $probe --verify-record $observed.RecordId $observed.Id $observed.Level ($observed.Utc.ToString($format, $culture)))
    Assert-Fixture ($LASTEXITCODE -eq 0 -and $projection.Count -eq 1 -and
        $projection[0] -ceq 'Projection preserved the structured synthetic event.') 'EMI did not preserve the synthetic event metadata.'

    $nativeCursor = @(& dotnet $probe --verify-native $suffix $start $end $observed.RecordId)
    Assert-Fixture ($LASTEXITCODE -eq 0 -and $nativeCursor.Count -eq 1 -and
        $nativeCursor[0] -ceq 'EMI_NATIVE_EVENT_CURSOR_PASSED') 'The bounded EMI native cursor did not preserve the synthetic event and cancellation.'

    $config = [System.Diagnostics.Eventing.Reader.EventLogConfiguration]::new($channel)
    try { $original = $config.SecurityDescriptor }
    finally { $config.Dispose() }
    Assert-Fixture (-not [string]::IsNullOrWhiteSpace($original)) 'Owned channel did not expose a restorable security descriptor.'
    $sd = [System.Security.AccessControl.RawSecurityDescriptor]::new($original)
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        # Event-log read access is bit 0x1. Deny only this runner's SID on this channel.
        $ace = [System.Security.AccessControl.CommonAce]::new(
            [System.Security.AccessControl.AceFlags]::None, [System.Security.AccessControl.AceQualifier]::AccessDenied,
            1, $identity.User, $false, $null)
        $sd.DiscretionaryAcl.InsertAce(0, $ace)
    }
    finally { $identity.Dispose() }

    $restorationRequired = $true
    Set-FixtureChannelAccess ($sd.GetSddlForm([System.Security.AccessControl.AccessControlSections]::All))
    $denied = $false
    try { $null = @(Read-FixtureRows $select) }
    catch {
        $exception = $_.Exception
        while ($null -ne $exception) {
            if ($exception -is [UnauthorizedAccessException] -or $exception.HResult -eq -2147024891) {
                $denied = $true
                break
            }
            $exception = $exception.InnerException
        }
        if (-not $denied) { throw }
    }
    Assert-Fixture $denied 'The native reader did not report access denied.'
    $nativeDenied = @(& dotnet $probe --verify-native-denied $suffix $start $end $observed.RecordId)
    Assert-Fixture ($LASTEXITCODE -eq 0 -and $nativeDenied.Count -eq 1 -and
        $nativeDenied[0] -ceq 'EMI_NATIVE_EVENT_CURSOR_DENIED') 'The bounded EMI native cursor did not preserve access denial.'

    Set-FixtureChannelAccess $original
    $restorationRequired = $false

    $restored = [System.Diagnostics.Eventing.Reader.EventLogConfiguration]::new($channel)
    try { Assert-Fixture ($restored.SecurityDescriptor -ceq $original) 'The original channel security descriptor was not restored.' }
    finally { $restored.Dispose() }
    $after = @(Read-FixtureRows '*')
    Assert-Fixture ((ConvertTo-Json -InputObject $after -Compress) -ceq (ConvertTo-Json -InputObject $before -Compress)) 'Event metadata or record identities changed during read verification.'
}
finally {
    if ($created) {
        try {
            if ($restorationRequired) { Set-FixtureChannelAccess $original }
        }
        finally { Remove-EventLog -LogName $channel }
    }
}
Assert-Fixture (-not [System.Diagnostics.EventLog]::Exists($channel)) 'Synthetic channel was not removed.'
Write-Output 'EMI_EVENT_PROJECTION_PASSED: native synthetic record metadata survived an injected message formatting error.'
Write-Output 'EMI_GENERATED_EVENT_QUERY_PASSED: the EMI predicate and native oracle selected the same synthetic record.'
Write-Output 'EMI_DISPOSABLE_EVENT_LOG_PASSED: exact UTC endpoints, level exclusion, native access denial, unchanged event metadata, and cleanup.'
Write-Output 'EMI_NATIVE_EVENT_CURSOR_PASSED: exact record identity, bounded cap, cancellation, fallback, denial and unchanged source.'
