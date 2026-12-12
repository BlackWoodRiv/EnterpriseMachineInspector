param([Parameter(Mandatory)][string]$Executable)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$root = $null
$stage = 'Create smoke output directory'
try {
    $root = New-Item -ItemType Directory -Path (Join-Path ([System.IO.Path]::GetTempPath()) "EMI-$([guid]::NewGuid())")
    $stage = 'Portable scan and coverage'
    $moduleIds = '01', '02', '03', '04', '05', '06', '08', '09', '10', '17', '21', '22', '23', '24', '26', '27', '28', '31', '37', '38'
    $scanArgs = foreach ($id in $moduleIds) { '--module'; $id }
    $stdout = & $Executable scan @scanArgs --output $root.FullName
    if ($LASTEXITCODE -ne 1) { throw "Expected partial scan exit 1, got $LASTEXITCODE." }
    $result = $stdout | ConvertFrom-Json
    $report = Get-Content -Raw (Join-Path $result.output 'summary.json') | ConvertFrom-Json
    if ($report.status -ne 'Partial' -or
        ($report.runs.collector.id -join ',') -ne ($moduleIds -join ',')) {
        throw 'Incorrect scan coverage or module order.'
    }

    $observationsByModule = @{}
    foreach ($run in $report.runs) {
        if ($run.result.status -ne 'Partial' -or $run.result.observations.Count -eq 0) {
            throw "Module $($run.collector.id) produced no observations."
        }
        if ($run.result.errorCode -eq 'CollectorTimeout') {
            throw "Module $($run.collector.id) exceeded its time budget."
        }
        $observationsByModule[$run.collector.id] = $run.result.observations
    }

    $stage = 'Typed local permission boundary'
    $capabilityJson = & $Executable permissions --capabilities
    if ($LASTEXITCODE -notin @(0, 1)) {
        throw 'The Windows permissions capability summary did not return valid collection status.'
    }
    $capabilitySummary = $capabilityJson | ConvertFrom-Json
    if ($capabilitySummary.platformSupported -ne $true -or
        $capabilitySummary.scopedFileMetadataRequiresConsent -ne $true -or
        ($capabilitySummary.localCapabilities.capability -join ',') -ne 'registryRead,serviceEnumeration,machineRootStoreRead') {
        throw 'The permissions summary did not preserve the supported platform and separate consent requirement.'
    }
    $knownProbeStates = @{
        Available = 'Available'; Missing = 'Missing'; AccessDenied = 'AccessDenied'; NotSupported = 'PlatformUnavailable'
    }
    foreach ($typed in $capabilitySummary.localCapabilities) {
        $scanProbe = @($observationsByModule['01'] | Where-Object {
            $_.entity -eq 'capability' -and $_.field -eq $typed.capability
        })
        if ($scanProbe.Count -ne 1 -or $typed.state -notin @('Available', 'Missing', 'AccessDenied', 'PlatformUnavailable', 'Unknown')) {
            throw 'The permissions summary returned an unexpected local probe or state.'
        }
        $prior = $scanProbe[0].value
        $expectedState = if ($prior -and $knownProbeStates.ContainsKey([string]$prior)) {
            $knownProbeStates[[string]$prior]
        } else { 'Unknown' }
        if ($typed.state -ne $expectedState) {
            throw 'The permissions summary differed from the prior local fixture probe.'
        }
    }
    if ($capabilitySummary.PSObject.Properties.Name -contains 'observations' -or
        ($capabilitySummary.localCapabilities | Where-Object {
            $_.PSObject.Properties.Name -contains 'source' -or $_.PSObject.Properties.Name -contains 'value'
        })) {
        throw 'The capability summary should not include raw permission observations.'
    }
    Write-Host 'Typed Windows permission boundary and scoped consent verified.'

    $stage = 'Native baseline observations'
    $fields = @{}
    foreach ($run in $report.runs) {
        foreach ($observation in $run.result.observations) {
            if ($observation.valueStatus -eq 'Present') {
                $fields[$observation.field] = $observation.value
            }
        }
    }
    if ($fields['pid'] -le 0 -or $fields['architecture'] -ne 'X64' -or
        $fields['usablePhysical'] -le 0 -or $fields['capacity'] -le 0 -or
        $fields['isElevated'] -isnot [bool] -or !$fields['framework'] -or !$fields['timeZone']) {
        throw 'Expected native Windows inventory observations were absent or invalid.'
    }

    $stage = 'Effective token observations'
    $token = $observationsByModule['01']
    $elevationType = $token | Where-Object { $_.field -eq 'elevationType' }
    $integrityRid = $token | Where-Object { $_.field -eq 'integrityRid' }
    $effectiveAdmin = $token | Where-Object { $_.field -eq 'effectiveAdministrator' }
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
        $expectedAdmin = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
        if ($elevationType.valueStatus -ne 'Present' -or
            $elevationType.value -notin @('Default', 'Full', 'Limited') -or
            $integrityRid.valueStatus -ne 'Present' -or
            $effectiveAdmin.value -ne $expectedAdmin) {
            throw 'Token metadata did not match the Windows smoke process context.'
        }
    }
    finally {
        $identity.Dispose()
    }

    $stage = 'Current token privilege and verified output ACL evidence'
    $privileges = @($token | Where-Object { $_.entity -eq 'execution:tokenPrivileges' })
    $available = @($privileges | Where-Object { $_.field -eq 'availablePrivilegeCount' })
    $enabled = @($privileges | Where-Object { $_.field -eq 'enabledPrivilegeCount' })
    $states = @($token | Where-Object { $_.entity -like 'execution:tokenPrivilege:*' -and $_.field -eq 'privilegeEnabled' })
    if ($available.Count -ne 1 -or $enabled.Count -ne 1 -or
        $available[0].valueStatus -ne 'Present' -or $enabled[0].valueStatus -ne 'Present' -or
        $available[0].value -ne $states.Count -or
        $enabled[0].value -ne @($states | Where-Object { $_.value -eq $true }).Count -or
        @($states | Where-Object { $_.value -isnot [bool] }).Count -ne 0) {
        throw 'Privilege summary does not match bounded current token rows.'
    }
    $outputAcl = @($token | Where-Object { $_.entity -eq 'execution:outputAcl' })
    if ($outputAcl.Count -ne 7 -or
        @($outputAcl | Where-Object { $_.field -eq 'daclProtected' -and $_.value -eq $true }).Count -ne 1 -or
        @($outputAcl | Where-Object { $_.field -eq 'explicitAllowRuleCount' -and $_.value -eq 1 }).Count -ne 1) {
        throw 'Verified private output ACL observations are missing.'
    }

    $stage = 'Local read capability probes'
    foreach ($probe in @('registryRead', 'serviceEnumeration', 'machineRootStoreRead')) {
        $capability = $token | Where-Object { $_.entity -eq 'capability' -and $_.field -eq $probe }
        if ($capability.value -ne 'Available' -or $capability.valueStatus -ne 'Present') {
            throw 'An expected read capability was unavailable on the Windows smoke fixture.'
        }
    }

    $stage = 'Physical memory inventory'
    $installed = $observationsByModule['03'] | Where-Object { $_.field -eq 'installedPhysical' }
    if ($installed.source -ne 'GetPhysicallyInstalledSystemMemory' -or $installed.unit -ne 'bytes' -or
        ($installed.valueStatus -eq 'Present' -and $installed.value -lt $fields['usablePhysical'])) {
        throw 'Installed RAM evidence was malformed or below the OS-usable amount.'
    }

    $stage = 'Installed versus usable RAM comparison'
    $usable = @($observationsByModule['03'] | Where-Object { $_.entity -eq 'memory' -and $_.field -eq 'usablePhysical' })
    $coverage = @($observationsByModule['03'] | Where-Object { $_.entity -eq 'memory' -and $_.field -eq 'installedUsableMemoryCoverage' })
    $gap = @($observationsByModule['03'] | Where-Object { $_.entity -eq 'memory' -and $_.field -eq 'installedMinusUsablePhysical' })
    $comparisonSource = 'GetPhysicallyInstalledSystemMemory and GlobalMemoryStatusEx'
    if ($usable.Count -ne 1 -or $coverage.Count -ne 1 -or $coverage[0].valueStatus -cne 'Present' -or
        $coverage[0].source -cne $comparisonSource -or $coverage[0].evidenceType -cne 'Inferred') {
        throw 'Memory comparison evidence was missing or malformed.'
    }
    if ($installed.valueStatus -ceq 'Present' -and $usable[0].valueStatus -ceq 'Present' -and
        [long]$usable[0].value -gt 0 -and [long]$installed.value -ge [long]$usable[0].value) {
        $expectedGap = [long]$installed.value - [long]$usable[0].value
        if ($coverage[0].value -cne 'Comparable' -or $gap.Count -ne 1 -or
            $gap[0].valueStatus -cne 'Present' -or $gap[0].unit -cne 'bytes' -or
            $gap[0].source -cne $comparisonSource -or $gap[0].evidenceType -cne 'Inferred' -or
            $gap[0].value -ne $expectedGap) {
            throw 'The reported RAM difference did not match the two reported Windows source samples.'
        }
        Write-Host 'Verified the installed-minus-usable RAM comparison against coherent hosted report samples.'
    } else {
        $expectedCoverage = if ($installed.valueStatus -cne 'Present' -and $usable[0].valueStatus -cne 'Present') {
            'BothUnavailable'
        } elseif ($installed.valueStatus -cne 'Present') {
            'InstalledUnavailable'
        } elseif ($usable[0].valueStatus -cne 'Present') {
            'UsableUnavailable'
        } else {
            'Inconsistent'
        }
        if ($coverage[0].value -cne $expectedCoverage -or $gap.Count -ne 0) {
            throw 'Unavailable or inconsistent RAM evidence produced a fabricated comparison.'
        }
        Write-Host 'RAM numerical comparison unavailable on the hosted runner; absence semantics were verified.'
    }

    $stage = 'Operating system page size'
    $pageSize = @($observationsByModule['03'] | Where-Object {
        $_.entity -eq 'memory' -and $_.field -eq 'systemPageSize'
    })
    $expectedPageSize = [System.Environment]::SystemPageSize
    if ($expectedPageSize -le 0 -or $pageSize.Count -ne 1 -or
        $pageSize[0].valueStatus -cne 'Present' -or $pageSize[0].unit -cne 'bytes' -or
        $pageSize[0].source -cne 'Environment.SystemPageSize' -or $pageSize[0].value -ne $expectedPageSize) {
        throw 'Reported page size did not match the Windows runner environment.'
    }
    Write-Host 'Verified single hardware page-size observation against the Windows runner.'

    $stage = 'Logical processor registry identity'
    $processor = $observationsByModule['03'] | Where-Object { $_.entity -eq 'cpu:0' }
    $processorKey = Get-Item -LiteralPath 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0'
    $expectedModel = $processorKey.GetValue('ProcessorNameString')
    $model = $processor | Where-Object { $_.field -eq 'modelName' }
    if ($expectedModel -is [string] -and ($model.valueStatus -ne 'Present' -or $model.value -cne $expectedModel)) {
        throw 'Reported processor model did not match the hardware registry.'
    }

    $stage = 'System-wide active processors'
    $activeLogical = $observationsByModule['03'] | Where-Object { $_.field -eq 'systemActiveLogicalProcessors' }
    $activeGroups = $observationsByModule['03'] | Where-Object { $_.field -eq 'systemActiveProcessorGroups' }
    if ($activeLogical.valueStatus -ne 'Present' -or $activeLogical.unit -ne 'count' -or
        $activeLogical.source -ne 'GetActiveProcessorCount(ALL_PROCESSOR_GROUPS)' -or
        $activeGroups.valueStatus -ne 'Present' -or $activeGroups.unit -ne 'count' -or
        $activeGroups.source -ne 'GetActiveProcessorGroupCount' -or $activeGroups.value -lt 1 -or
        $activeLogical.value -lt $activeGroups.value -or $activeLogical.value -lt $fields['processVisibleLogicalProcessors']) {
        throw 'System-wide active processor evidence was missing or inconsistent.'
    }
    if ($activeGroups.value -eq 1) {
        $expectedLogical = (Get-CimInstance Win32_ComputerSystem -Property NumberOfLogicalProcessors).NumberOfLogicalProcessors
        if ($expectedLogical -gt 0 -and $activeLogical.value -ne $expectedLogical) {
            throw 'The single-group active processor count did not match Windows system inventory.'
        }
    }

    $stage = 'Local Windows group names'
    $expectedGroup = Get-LocalGroup -SID 'S-1-5-32-544'
    $groupObservations = $observationsByModule['05']
    $groupCount = $groupObservations | Where-Object { $_.field -eq 'observedGroupCount' }
    $group = $groupObservations | Where-Object { $_.field -eq 'localGroupName' -and $_.value -ceq $expectedGroup.Name }
    if ($groupCount.valueStatus -ne 'Present' -or $groupCount.value -lt 1 -or
        !$group -or $group.classification -ne 'Restricted') {
        throw 'The local Administrators group was absent or its name was not classified.'
    }

    $stage = 'Native processor topology counts'
    # The disposable runner's CIM provider is an independent sanity check on the OS-reported counts.
    $processorRows = @(Get-CimInstance -ClassName Win32_Processor -Property NumberOfCores,NumberOfEnabledCore,NumberOfLogicalProcessors)
    $expectedCoreCount = 0
    $expectedLogicalCount = 0
    foreach ($processorRow in $processorRows) {
        $enabled = if ($processorRow.NumberOfEnabledCore -gt 0) { $processorRow.NumberOfEnabledCore } else { $processorRow.NumberOfCores }
        if ($enabled -lt 1 -or $processorRow.NumberOfLogicalProcessors -lt $enabled) {
            throw 'The hosted processor fixture did not expose a coherent CIM topology.'
        }
        $expectedCoreCount += $enabled
        $expectedLogicalCount += $processorRow.NumberOfLogicalProcessors
    }
    if ($processorRows.Count -eq 0) { throw 'The hosted processor fixture reported no processors.' }
    $topologyChecks = @{
        systemProcessorPackageCount = @($processorRows.Count, 'RelationProcessorPackage')
        systemPhysicalCoreCount = @($expectedCoreCount, 'RelationProcessorCore')
        topologyLogicalProcessorCount = @($expectedLogicalCount, 'RelationProcessorCore')
    }
    foreach ($field in $topologyChecks.Keys) {
        $expected = $topologyChecks[$field]
        $item = @($observationsByModule['03'] | Where-Object { $_.entity -eq 'cpu' -and $_.field -eq $field })
        if ($item.Count -ne 1 -or $item[0].valueStatus -cne 'Present' -or
            $item[0].value -ne $expected[0] -or $item[0].unit -cne 'count' -or
            $item[0].source -cne ('GetLogicalProcessorInformationEx.' + $expected[1])) {
            throw 'Native processor topology did not match the hosted CIM aggregate.'
        }
    }
    Write-Host 'Verified package, enabled-core and logical topology counts on hosted Windows.'

    $stage = 'Processor cache cross-check'
    # CIM cache rows describe a firmware view. Their population and topology need not match RelationCache.
    # https://learn.microsoft.com/windows/win32/cimwin32prov/win32-cachememory
    try {
        $cimCache = @(Get-CimInstance -ClassName Win32_CacheMemory -Property Level, InstalledSize, LineSize -ErrorAction Stop)
        $cimUsable = @($cimCache | Where-Object { $_.Level -gt 0 -and $_.InstalledSize -gt 0 }).Count
        Write-Host "CIM cache rows with a level and size: $cimUsable. Firmware rows alone do not verify runtime cache totals or line sizes."
    }
    catch {
        Write-Host 'CIM cache information unavailable; independent CIM evidence is unverified.'
    }

    # The legacy API is group-local. Compare it with the package report only on an x64 single-group runner.
    # https://learn.microsoft.com/windows/win32/api/winnt/ns-winnt-system_logical_processor_information
    if ([IntPtr]::Size -eq 8 -and $activeGroups.value -eq 1) {
        Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class EmiWindowsSmokeLegacyCache
{
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetLogicalProcessorInformation(IntPtr buffer, ref uint length);
    public sealed class CacheRow
    {
        public int Level { get; set; }
        public uint Size { get; set; }
        public ushort Line { get; set; }
        public ulong ProcessorMask { get; set; }
    }
    public static int CountRepresentedProcessors(CacheRow[] rows)
    {
        ulong union = 0;
        foreach (CacheRow row in rows) union |= row.ProcessorMask;
        int count = 0;
        while (union != 0)
        {
            union &= union - 1;
            count++;
        }
        return count;
    }
    public static CacheRow[] Read()
    {
        if (IntPtr.Size != 8) return Array.Empty<CacheRow>();
        const int rowSize = 32;
        uint length = 0;
        if (GetLogicalProcessorInformation(IntPtr.Zero, ref length) ||
            Marshal.GetLastWin32Error() != 122 || length == 0 || length > 1024 * 1024 ||
            length % rowSize != 0) return Array.Empty<CacheRow>();
        uint allocated = length;
        IntPtr buffer = Marshal.AllocHGlobal((int)allocated);
        try
        {
            if (!GetLogicalProcessorInformation(buffer, ref length) || length > allocated ||
                length % rowSize != 0) return Array.Empty<CacheRow>();
            var rows = new List<CacheRow>();
            for (int offset = 0; offset < length; offset += rowSize)
            {
                if (Marshal.ReadInt32(buffer, offset + 8) != 2) continue;
                rows.Add(new CacheRow
                {
                    ProcessorMask = unchecked((ulong)Marshal.ReadInt64(buffer, offset)),
                    Level = Marshal.ReadByte(buffer, offset + 16),
                    Line = unchecked((ushort)Marshal.ReadInt16(buffer, offset + 18)),
                    Size = unchecked((uint)Marshal.ReadInt32(buffer, offset + 20))
                });
            }
            return rows.ToArray();
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }
}
'@
        $legacy = @([EmiWindowsSmokeLegacyCache]::Read())
        $comparableCacheLevels = 0
        $comparableCacheRows = [System.Collections.Generic.List[EmiWindowsSmokeLegacyCache+CacheRow]]::new()
        foreach ($group in @($legacy | Where-Object { $_.Level -ge 1 -and $_.Level -le 4 } | Group-Object Level)) {
            $cacheEntity = 'cpu:cache:L' + $group.Name
            $rows = @($observationsByModule['03'] | Where-Object { $_.entity -ceq $cacheEntity })
            $count = @($rows | Where-Object { $_.field -ceq 'cacheRecordCount' })
            $bytes = @($rows | Where-Object { $_.field -ceq 'cacheObservedBytes' })
            $minLine = @($rows | Where-Object { $_.field -ceq 'cacheMinLineBytes' })
            $maxLine = @($rows | Where-Object { $_.field -ceq 'cacheMaxLineBytes' })
            if ($count.Count -ne 1 -or $count[0].value -ne $group.Count -or
                @($group.Group | Where-Object { $_.Size -eq 0 -or $_.Line -eq 0 }).Count -ne 0) {
                continue
            }
            $expectedBytes = ($group.Group | Measure-Object -Property Size -Sum).Sum
            $lineRange = $group.Group | Measure-Object -Property Line -Minimum -Maximum
            if ($bytes.Count -ne 1 -or $minLine.Count -ne 1 -or $maxLine.Count -ne 1 -or
                @(@($bytes + $minLine + $maxLine) | Where-Object {
                    $_.unit -cne 'bytes' -or $_.valueStatus -cne 'Present' -or
                    $_.source -cne 'GetLogicalProcessorInformationEx.RelationCache'
                }).Count -ne 0 -or $bytes[0].value -ne $expectedBytes -or
                $minLine[0].value -ne $lineRange.Minimum -or $maxLine[0].value -ne $lineRange.Maximum) {
                throw 'Conforming single-group cache observations disagree with the legacy runtime topology API.'
            }
            foreach ($cacheRow in $group.Group) { $comparableCacheRows.Add($cacheRow) }
            $comparableCacheLevels++
        }
        if ($comparableCacheLevels -gt 0) {
            Write-Host "Verified cache size totals and line-size ranges against the legacy topology API for $comparableCacheLevels comparable levels."
            # Per-record masks stay in the local test. Count their union, never emit mask positions.
            $representedProcessors = [EmiWindowsSmokeLegacyCache]::CountRepresentedProcessors($comparableCacheRows.ToArray())
            if ($representedProcessors -lt 1 -or $representedProcessors -gt $activeLogical.value) {
                throw 'Comparable legacy cache records did not represent a valid subset of active processors.'
            }
            Write-Host "Comparable legacy cache levels represent $representedProcessors of $($activeLogical.value) active logical processors on the hosted fixture."
        }
        else {
            Write-Host 'Cache comparison not run: legacy and package coverage did not provide compatible populated levels.'
        }
    }
    else {
        Write-Host 'Cache comparison not run: the legacy comparator requires a single processor group and x64.'
    }

    $stage = 'System volume identity'
    $storage = $report.runs | Where-Object { $_.collector.id -eq '04' }
    $systemVolume = $storage.result.observations | Where-Object { $_.entity -eq "$env:SystemDrive\" }
    $guid = $systemVolume | Where-Object { $_.field -eq 'volumeGuidPath' }
    $available = $systemVolume | Where-Object { $_.field -eq 'availableToCaller' }
    if ($guid.valueStatus -ne 'Present' -or
        $guid.value -notlike '\\?\Volume{*}\' -or
        $available.valueStatus -ne 'Present' -or $available.unit -ne 'bytes' -or
        $available.value -lt 0) {
        throw 'Fixed system volume identity or available space was missing.'
    }

    $stage = 'Fixed drive candidate coverage'
    $entrySource = 'System.IO.DriveInfo'
    $driveCoverage = @($storage.result.observations | Where-Object { $_.entity -eq 'storage:fixedDriveLetters' })
    $coverageState = @($driveCoverage | Where-Object { $_.field -eq 'driveCandidateCoverage' })
    $candidateCount = @($driveCoverage | Where-Object { $_.field -eq 'driveCandidatesSampled' })
    $fixedCount = @($driveCoverage | Where-Object { $_.field -eq 'fixedDriveLettersSampled' })
    # Capability observations share this entity but have their own native provenance.
    $windowsCandidates = [System.IO.DriveInfo]::GetDrives()
    $windowsFixedCount = @($windowsCandidates | Where-Object { $_.DriveType -eq [System.IO.DriveType]::Fixed }).Count
    if ($coverageState.Count -ne 1 -or $candidateCount.Count -ne 1 -or $fixedCount.Count -ne 1 -or
        $coverageState[0].value -cne 'Complete' -or
        @(($coverageState + $candidateCount + $fixedCount) | Where-Object {
            $_.source -cne $entrySource -or $_.valueStatus -cne 'Present'
        }).Count -ne 0 -or
        $candidateCount[0].unit -cne 'count' -or $fixedCount[0].unit -cne 'count' -or
        $candidateCount[0].value -gt 26 -or $fixedCount[0].value -lt 1 -or
        $candidateCount[0].value -ne $windowsCandidates.Length -or $fixedCount[0].value -ne $windowsFixedCount) {
        throw 'Fixed drive sampling coverage did not match the hosted Windows candidate counts.'
    }
    Write-Host 'Verified fixed-drive coverage and counts on the hosted Windows runner.'

    $stage = 'System volume filesystem capability flags'
    # Query the same disposable root independently; omit label, serial and filesystem-name buffers.
    # https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-getvolumeinformationw
    Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
public static class EmiWindowsSmokeVolumeProbe
{
    [DllImport("kernel32.dll", EntryPoint = "GetVolumeInformationW", ExactSpelling = true,
        CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool ReadFlags(string root, System.IntPtr volumeName, uint volumeNameLength,
        System.IntPtr serialNumber, System.IntPtr maxComponentLength, out uint flags,
        System.IntPtr fileSystemName, uint fileSystemNameLength);
}
'@
    [uint32]$fileSystemFlags = 0
    if (![EmiWindowsSmokeVolumeProbe]::ReadFlags("$env:SystemDrive\", [IntPtr]::Zero, 0,
            [IntPtr]::Zero, [IntPtr]::Zero, [ref]$fileSystemFlags, [IntPtr]::Zero, 0)) {
        throw 'The independent hosted system-volume flags query failed.'
    }
    $requiredFileSystemFlags = @{
        fileSystemPreservesNameCase = 0x02
        fileSystemSupportsUnicodeNames = 0x04
        fileSystemSupportsFileCompression = 0x10
        fileSystemSupportsSparseFiles = 0x40
    }
    foreach ($field in $requiredFileSystemFlags.Keys) {
        $item = @($systemVolume | Where-Object { $_.field -ceq $field })
        $expectedFlag = ($fileSystemFlags -band $requiredFileSystemFlags[$field]) -ne 0
        if ($item.Count -ne 1 -or $item[0].valueStatus -cne 'Present' -or
            $item[0].value -isnot [bool] -or $item[0].value -ne $expectedFlag -or
            $item[0].source -cne 'GetVolumeInformationW.lpFileSystemFlags') {
            throw ('Reported system-volume capability did not match the hosted native flag: ' + $field)
        }
    }
    Write-Host 'Verified four system-volume filesystem capability flags on hosted Windows.'

    $stage = 'System volume free-space projections'
    $rawFree = @($systemVolume | Where-Object { $_.field -ceq 'free' })
    $rawCapacity = @($systemVolume | Where-Object { $_.field -ceq 'capacity' })
    $freeGiB = @($systemVolume | Where-Object { $_.field -ceq 'freeGiB' })
    $freePercent = @($systemVolume | Where-Object { $_.field -ceq 'freePercent' })
    $projectionSource = 'DriveInfo.TotalSize and DriveInfo.TotalFreeSpace'
    if ($rawFree.Count -ne 1 -or $rawCapacity.Count -ne 1 -or
        $freeGiB.Count -ne 1 -or $freePercent.Count -ne 1 -or $rawFree[0].unit -cne 'bytes' -or
        $rawCapacity[0].unit -cne 'bytes' -or $freeGiB[0].unit -cne 'GiB' -or
        $freePercent[0].unit -cne 'percent' -or $freeGiB[0].source -cne $projectionSource -or
        $freePercent[0].source -cne $projectionSource -or $freeGiB[0].evidenceType -cne 'Inferred' -or
        $freePercent[0].evidenceType -cne 'Inferred') {
        throw 'Fixed-volume free-space projections did not preserve units and source.'
    }
    # Compare against the same sample: another read can change free space while the runner is active.
    if ($rawFree[0].valueStatus -ceq 'Present' -and $rawCapacity[0].valueStatus -ceq 'Present' -and
        [long]$rawCapacity[0].value -gt 0 -and [long]$rawFree[0].value -ge 0 -and
        [long]$rawFree[0].value -le [long]$rawCapacity[0].value) {
        $expectedGiB = [double]$rawFree[0].value / 1073741824d
        $expectedPercent = 100d * ([double]$rawFree[0].value / [double]$rawCapacity[0].value)
        if ($freeGiB[0].valueStatus -cne 'Present' -or $freePercent[0].valueStatus -cne 'Present' -or
            $null -eq $freeGiB[0].value -or $null -eq $freePercent[0].value -or
            [Math]::Abs([double]$freeGiB[0].value - $expectedGiB) -gt 0.00000001 -or
            [Math]::Abs([double]$freePercent[0].value - $expectedPercent) -gt 0.00000001) {
            throw 'Fixed-volume free-space projections did not agree with the reported source sample.'
        }
        Write-Host 'Verified hosted system-volume free bytes, GiB and percentage from one coherent sample.'
    } else {
        if ($null -ne $freeGiB[0].value -or $null -ne $freePercent[0].value -or
            $freeGiB[0].valueStatus -cne 'Unresolved' -or $freePercent[0].valueStatus -cne 'Unresolved') {
            throw 'An unavailable or conflicting fixed-volume sample produced free-space projections.'
        }
        Write-Host 'System-volume free-space formula not checked: source sample was unavailable or inconsistent.'
    }

    $stage = 'Fixed system volume allocation unit'
    # Win32_Volume exposes allocation size for formatted NTFS volumes; request just BlockSize on this runner.
    # https://learn.microsoft.com/en-us/previous-versions/windows/desktop/legacy/aa394515(v=vs.85)
    if ($env:SystemDrive -notmatch '^[A-Za-z]:$') { throw 'The hosted system drive is not a fixed drive-letter fixture.' }
    $cimVolume = @(Get-CimInstance -ClassName Win32_Volume -Property BlockSize -Filter "DriveLetter = '$($env:SystemDrive)' AND FileSystem = 'NTFS'" -ErrorAction Stop)
    if ($cimVolume.Count -ne 1 -or $cimVolume[0].BlockSize -le 1) {
        Write-Host 'System-volume allocation unit not independently verified: no usable NTFS CIM block size.'
    }
    else {
        $allocationUnit = @($systemVolume | Where-Object { $_.field -ceq 'allocationUnitBytes' })
        if ($allocationUnit.Count -ne 1 -or $allocationUnit[0].valueStatus -cne 'Present' -or
            $allocationUnit[0].unit -cne 'bytes' -or $allocationUnit[0].evidenceType -cne 'Inferred' -or
            $allocationUnit[0].source -cne 'GetDiskFreeSpaceW sectors per cluster and bytes per sector' -or
            $allocationUnit[0].value -ne $cimVolume[0].BlockSize) {
            throw 'Fixed system-volume allocation unit did not match hosted NTFS CIM evidence.'
        }
        Write-Host 'Verified the system-volume allocation unit against hosted NTFS CIM evidence.'
    }

    $stage = 'OS registry evidence'
    $os = $report.runs | Where-Object { $_.collector.id -eq '02' }
    $boot = $os.result.observations | Where-Object { $_.field -eq 'estimatedBootTimeUtc' }
    $install = $os.result.observations | Where-Object { $_.field -eq 'registryReportedInstallTimeUtc' }
    $osKey = Get-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $expectedInstall = $osKey.GetValue('InstallDate')
    if ($boot.evidenceType -ne 'Inferred' -or $boot.valueStatus -ne 'Present' -or
        $install.evidenceType -ne 'Configured') {
        throw 'OS evidence provenance was missing.'
    }
    if ($expectedInstall -is [int] -and $expectedInstall -gt 0 -and
        ($install.valueStatus -ne 'Present' -or
         ([DateTimeOffset]$install.value).ToUnixTimeSeconds() -ne $expectedInstall)) {
        throw 'OS install time did not match the registry record.'
    }
    $fileTime = $os.result.observations | Where-Object { $_.field -eq 'registryReportedInstallFileTimeUtc' }
    $installAgreement = $os.result.observations | Where-Object { $_.field -eq 'registryInstallRecordAgreement' }
    $expectedFileTime = $osKey.GetValue('InstallTime')
    if ($fileTime.evidenceType -ne 'Configured' -or $installAgreement.evidenceType -ne 'Inferred') {
        throw 'Installation record cross-check provenance was missing.'
    }
    if ($expectedFileTime -is [long] -and $expectedFileTime -gt 0 -and
        $expectedFileTime -le ([DateTimeOffset]::MaxValue).ToFileTime()) {
        if ($fileTime.valueStatus -ne 'Present' -or ([DateTimeOffset]$fileTime.value).ToFileTime() -ne $expectedFileTime) {
            throw 'OS FILETIME did not match its registry record.'
        }
        if ($install.valueStatus -eq 'Present') {
            $expectedAgreement = if (([DateTimeOffset]$fileTime.value).ToUnixTimeSeconds() -eq
                ([DateTimeOffset]$install.value).ToUnixTimeSeconds()) { 'Match' } else { 'Different' }
            if ($installAgreement.valueStatus -ne 'Present' -or $installAgreement.value -cne $expectedAgreement) {
                throw 'Installation record comparison did not match the observed timestamps.'
            }
        } elseif ($installAgreement.valueStatus -ne 'Unresolved' -or $null -ne $installAgreement.value) {
            throw 'An unavailable InstallDate produced an installation record comparison.'
        }
    } elseif ($fileTime.valueStatus -eq 'Present' -or $null -ne $fileTime.value -or
        $installAgreement.valueStatus -ne 'Unresolved' -or $null -ne $installAgreement.value) {
        throw 'Missing or invalid FILETIME produced a usable installation record comparison.'
    }
    Write-Host 'Verified the installation record cross-check against the hosted registry.'

    $stage = 'OS runtime build and bit width'
    # OSArchitecture is localized and indicates bit width, not the CPU instruction set.
    # https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-operatingsystem
    $osCim = Get-CimInstance -ClassName Win32_OperatingSystem -Property BuildNumber,OSArchitecture -ErrorAction Stop
    $reportedVersion = $os.result.observations | Where-Object { $_.field -eq 'version' }
    $reportedArchitecture = $os.result.observations | Where-Object { $_.field -eq 'architecture' }
    $observedBuild = ([version]$reportedVersion.value).Build
    [int]$cimBuild = 0
    if ($reportedVersion.valueStatus -ne 'Present' -or
        $reportedVersion.source -ne 'Environment.OSVersion' -or
        -not [int]::TryParse([string]$osCim.BuildNumber, [ref]$cimBuild) -or
        $cimBuild -le 0 -or $observedBuild -ne $cimBuild) {
        throw 'Reported runtime build did not match local CIM operating system evidence.'
    }
    Write-Host 'Verified the reported runtime build against hosted CIM operating system evidence.'

    $reportedWidth = switch ($reportedArchitecture.value) {
        { $_ -in @('X64', 'Arm64') } { 64; break }
        { $_ -in @('X86', 'Arm') } { 32; break }
        default { 0 }
    }
    if ($reportedArchitecture.valueStatus -ne 'Present' -or
        $reportedArchitecture.source -ne 'RuntimeInformation.OSArchitecture' -or $reportedWidth -eq 0) {
        throw 'Missing or unsupported reported Windows architecture evidence.'
    }
    $nativeArchitecture = $os.result.observations | Where-Object { $_.field -eq 'nativeMachineArchitecture' }
    $architectureAgreement = $os.result.observations | Where-Object { $_.field -eq 'nativeRuntimeArchitectureAgreement' }
    $processorArchitectures = @(Get-CimInstance -ClassName Win32_Processor -Property Architecture -ErrorAction Stop |
        Select-Object -ExpandProperty Architecture -Unique)
    if ($processorArchitectures.Count -ne 1) { throw 'Expected one native processor architecture on the hosted VM.' }
    $expectedArchitecture = switch ($processorArchitectures[0]) {
        0 { 'X86' }
        5 { 'Arm' }
        9 { 'X64' }
        12 { 'Arm64' }
        default { throw 'Unsupported native architecture on the hosted VM.' }
    }
    $expectedAgreement = if ($expectedArchitecture -ceq $reportedArchitecture.value) { 'Match' } else { 'Different' }
    if ($nativeArchitecture.source -cne 'IsWow64Process2.pNativeMachine' -or
        $nativeArchitecture.valueStatus -ne 'Present' -or $nativeArchitecture.value -cne $expectedArchitecture -or
        $architectureAgreement.valueStatus -ne 'Present' -or $architectureAgreement.value -cne $expectedAgreement) {
        throw 'The native architecture cross-check did not match the hosted processor evidence.'
    }
    Write-Host 'Verified the native architecture cross-check against hosted CIM processor evidence.'
    if ([string]$osCim.OSArchitecture -match '^\s*(32|64)-bit\s*$') {
        if ($reportedWidth -ne [int]$Matches[1]) {
            throw 'Reported Windows architecture bit width did not match CIM.'
        }
        Write-Host 'Verified the reported OS architecture bit width against hosted CIM evidence.'
    } else {
        Write-Host 'Exact OS architecture bit-width check unavailable: CIM value was not in a comparable format.'
    }

    $stage = 'OS firmware boot mode'
    $firmware = $os.result.observations | Where-Object { $_.field -eq 'firmwareBootMode' }
    $nativeFirmware = (Get-ComputerInfo -Property BiosFirmwareType).BiosFirmwareType
    if ($firmware.source -ne 'GetFirmwareType' -or
        $firmware.valueStatus -ne 'Present' -or
        $firmware.value -notin @('BIOS', 'UEFI') -or
        ($nativeFirmware -in @('BIOS', 'UEFI') -and $firmware.value -ne $nativeFirmware)) {
        throw 'Reported firmware boot mode did not match the Windows firmware evidence.'
    }

    $stage = 'Hosted Windows local UTC offset'
    $clockRows = @($observationsByModule['38'] | Where-Object { $_.entity -ceq 'clock' })
    $utcRow = @($clockRows | Where-Object { $_.field -ceq 'utcTime' })
    $offsetMinutes = @($clockRows | Where-Object { $_.field -ceq 'utcOffsetMinutes' })
    $offsetSeconds = @($clockRows | Where-Object { $_.field -ceq 'utcOffset' })
    if ($utcRow.Count -ne 1 -or $utcRow[0].valueStatus -cne 'Present' -or
        $offsetMinutes.Count -ne 1 -or $offsetSeconds.Count -ne 1 -or
        $offsetMinutes[0].valueStatus -cne 'Present' -or $offsetSeconds[0].valueStatus -cne 'Present' -or
        $offsetMinutes[0].source -cne 'DateTimeOffset.Offset' -or $offsetSeconds[0].source -cne 'DateTimeOffset.Offset' -or
        $offsetMinutes[0].unit -cne 'minutes' -or $offsetSeconds[0].unit -cne 'seconds') {
        throw 'Reported UTC offset was missing required source, status or units.'
    }
    $sampleUtc = ([DateTimeOffset]$utcRow[0].value).ToUniversalTime()
    $hostedOffset = [TimeZoneInfo]::Local.GetUtcOffset($sampleUtc)
    if ($offsetMinutes[0].value -ne $hostedOffset.TotalMinutes -or
        $offsetSeconds[0].value -ne $hostedOffset.TotalSeconds) {
        throw 'Reported signed UTC offsets did not match the hosted Windows timezone at the sampled instant.'
    }
    Write-Host "Verified hosted Windows UTC offset in minutes and seconds; signed minutes: $($offsetMinutes[0].value)."

    $stage = 'Windows Time registry evidence'
    $time = $report.runs | Where-Object { $_.collector.id -eq '38' }
    $registry = $time.result.observations | Where-Object { $_.entity -eq 'windowsTime.local' }
    $mode = $registry | Where-Object { $_.field -eq 'syncMode' }
    $timeKey = Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters'
    $expectedMode = $timeKey.GetValue('Type')
    if ($mode.evidenceType -ne 'Configured' -or
        ($null -ne $expectedMode -and ($mode.valueStatus -ne 'Present' -or $mode.value -ne $expectedMode)) -or
        ($null -eq $expectedMode -and $mode.valueStatus -ne 'Missing')) {
        throw 'Time collector did not report the configured Windows Time mode.'
    }

    $stage = 'Network adapter inventory'
    $interfaces = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()
    $networkNames = $observationsByModule['06'] | Where-Object { $_.field -eq 'name' -and $_.valueStatus -eq 'Present' }
    if (!($networkNames | Where-Object { $interfaces.Id -contains ($_.entity -replace '^adapter:', '') })) {
        throw 'Network inventory did not contain a local adapter identity.'
    }

    $ipv4 = $interfaces | Where-Object { $_.Supports([System.Net.NetworkInformation.NetworkInterfaceComponent]::IPv4) } | Select-Object -First 1
    if ($ipv4) {
        $ipv4Properties = $ipv4.GetIPProperties().GetIPv4Properties()
        $ipv4Mtu = $observationsByModule['06'] | Where-Object {
            $_.entity -eq "adapter:$($ipv4.Id)" -and $_.field -eq 'ipv4Mtu'
        }
        if ($ipv4Mtu.valueStatus -ne 'Present' -or $ipv4Mtu.value -ne $ipv4Properties.Mtu) {
            throw 'Observed IPv4 MTU did not match the local interface property.'
        }
    }

    $ipv6 = $interfaces | Where-Object { $_.Supports([System.Net.NetworkInformation.NetworkInterfaceComponent]::IPv6) } | Select-Object -First 1
    if ($ipv6) {
        $ipv6Properties = $ipv6.GetIPProperties().GetIPv6Properties()
        $ipv6Observations = $observationsByModule['06'] | Where-Object { $_.entity -eq "adapter:$($ipv6.Id)" }
        $ipv6Mtu = $ipv6Observations | Where-Object { $_.field -eq 'ipv6Mtu' }
        $ipv6Index = $ipv6Observations | Where-Object { $_.field -eq 'ipv6InterfaceIndex' }
        if ($ipv6Mtu.valueStatus -ne 'Present' -or $ipv6Mtu.value -ne $ipv6Properties.Mtu -or
            $ipv6Index.valueStatus -ne 'Present' -or $ipv6Index.value -ne $ipv6Properties.Index) {
            throw 'Observed IPv6 properties did not match the local interface.'
        }
    }

    $stage = 'Software inventory'
    $software = $observationsByModule['08']
    $machineSources = $software | Where-Object {
        $_.field -eq 'sourceReadable' -and $_.entity -like 'Registry:HKLM*' -and $_.value -eq $true
    }
    $products = $software | Where-Object {
        $_.field -eq 'displayName' -and $_.source -like 'Registry:HKLM*' -and $_.valueStatus -eq 'Present'
    }
    if (!$machineSources -or !$products) { throw 'Installed software inventory had no readable machine products.' }

    $stage = 'Service inventory'
    $eventLog = Get-Service -Name 'EventLog'
    $service = $observationsByModule['09'] | Where-Object {
        $_.entity -eq $eventLog.Name -and $_.field -eq 'state'
    }
    if ($service.valueStatus -ne 'Present' -or $service.value -ne $eventLog.Status.ToString()) {
        throw 'SCM inventory did not match the Windows Event Log service state.'
    }

    $stage = 'Service process hosting'
    # sc.exe query reads the SCM's observed status, not the configured registry Type.
    # Do not log the command output or interpret the observed status as current PID sharing.
    $scStatus = & sc.exe query EventLog
    if ($LASTEXITCODE -ne 0) { throw 'The Windows fixture service status could not be queried.' }
    $reportedType = [regex]::Match(($scStatus -join [Environment]::NewLine), '(?im)^\s*TYPE\s*:\s*([0-9A-F]+)\b')
    if (!$reportedType.Success) { throw 'The Windows fixture did not report a service type.' }
    $observedType = [Convert]::ToUInt32($reportedType.Groups[1].Value, 16)
    $expectedHosting = $null
    if ($observedType -in @(0x10, 0x110, 0x50, 0xd0)) { $expectedHosting = 'OwnProcess' }
    elseif ($observedType -in @(0x20, 0x120, 0x60, 0xe0)) { $expectedHosting = 'SharedProcess' }
    $expectedHostingStatus = if ($null -eq $expectedHosting) { 'Unresolved' } else { 'Present' }
    $hosting = @($observationsByModule['09'] | Where-Object {
        $_.entity -eq $eventLog.Name -and $_.field -eq 'processHosting'
    })
    if ($hosting.Count -ne 1 -or $hosting[0].valueStatus -cne $expectedHostingStatus -or
        $hosting[0].source -cne 'Service Control Manager:EnumServicesStatusExW' -or
        $hosting[0].value -cne $expectedHosting) {
        throw ('Reported service hosting did not match observed SCM status (type 0x{0:X}; expected {1}).' -f
            $observedType, $expectedHostingStatus)
    }
    Write-Host ('Verified SCM process hosting status against Windows (type 0x{0:X}; {1}).' -f
        $observedType, $expectedHostingStatus)
    $stage = 'Service startup configuration'

    $startMode = $observationsByModule['09'] | Where-Object {
        $_.entity -eq $eventLog.Name -and $_.field -eq 'startModeCode'
    }
    if ($startMode.valueStatus -ne 'Present' -or
        $startMode.evidenceType -ne 'Configured' -or $startMode.value -ne [int]$eventLog.StartType) {
        throw 'SCM start mode did not match the Windows Event Log service configuration.'
    }

    if ($eventLog.StartType.ToString() -eq 'Automatic') {
        $serviceKey = Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog'
        $expectedDelay = $serviceKey.GetValue('DelayedAutoStart', 0) -ne 0
        $delay = $observationsByModule['09'] | Where-Object {
            $_.entity -eq $eventLog.Name -and $_.field -eq 'delayedAutomaticStart'
        }
        if ($delay.valueStatus -ne 'Present' -or $delay.value -isnot [bool] -or $delay.value -ne $expectedDelay) {
            throw 'SCM delayed automatic start did not match the Windows Event Log service configuration.'
        }
    }

    $stage = 'Observed service PID coverage'
    # Windows defines PID validity by observed runtime state, not configured start mode.
    # https://learn.microsoft.com/windows/win32/api/winsvc/nf-winsvc-queryservicestatusex
    $pidObservations = $observationsByModule['09']
    $pidRows = @{}
    foreach ($row in @($pidObservations | Where-Object { $_.field -ceq 'processId' })) {
        if ($pidRows.ContainsKey($row.entity)) {
            throw 'The SCM snapshot provided duplicate process ID observations for one service.'
        }
        $pidRows[$row.entity] = $row
    }
    $expectedPidCounts = @{
        processIdReported = 0
        processIdExpectedButMissing = 0
        processIdNotApplicable = 0
        processIdStateUncertain = 0
    }
    $stateRows = @($pidObservations | Where-Object { $_.field -ceq 'stateCode' })
    foreach ($state in $stateRows) {
        $servicePid = $pidRows[$state.entity]
        if ($null -eq $servicePid) { throw 'A sampled service did not have a PID evidence row.' }
        if ($state.value -in @(4, 5, 6, 7)) {
            if ($servicePid.valueStatus -ceq 'Present' -and [long]$servicePid.value -gt 0) {
                $expectedPidCounts.processIdReported++
            } elseif ($servicePid.valueStatus -ceq 'Unresolved' -and $null -eq $servicePid.value) {
                $expectedPidCounts.processIdExpectedButMissing++
            } else {
                throw 'Expected PID evidence did not match the observed service state.'
            }
        } elseif ($state.value -eq 1) {
            if ($servicePid.valueStatus -cne 'NotApplicable' -or $null -ne $servicePid.value) {
                throw 'A stopped service exposed an inapplicable PID as valid.'
            }
            $expectedPidCounts.processIdNotApplicable++
        } else {
            if ($servicePid.valueStatus -cne 'Unresolved' -or $null -ne $servicePid.value) {
                throw 'An uncertain service state exposed a PID as valid.'
            }
            $expectedPidCounts.processIdStateUncertain++
        }
    }
    foreach ($field in $expectedPidCounts.Keys) {
        $row = @($pidObservations | Where-Object { $_.entity -ceq 'scm:coverage' -and $_.field -ceq $field })
        if ($row.Count -ne 1 -or $row[0].valueStatus -cne 'Present' -or $row[0].unit -cne 'count' -or
            $row[0].evidenceType -cne 'Inferred' -or $row[0].value -ne $expectedPidCounts[$field]) {
            throw 'The aggregate PID coverage did not match detailed hosted SCM observations.'
        }
    }
    Write-Host "Verified PID coverage against $($stateRows.Count) hosted service observation rows."

    $stage = 'Automatic service delay coverage'
    $serviceObservations = $observationsByModule['09']
    $automatic = @($serviceObservations | Where-Object {
        $_.field -ceq 'startModeCode' -and $_.valueStatus -ceq 'Present' -and $_.value -eq 2
    })
    $delayByService = @{}
    foreach ($row in @($serviceObservations | Where-Object { $_.field -ceq 'delayedAutomaticStart' })) {
        if ($delayByService.ContainsKey($row.entity)) {
            throw 'The SCM snapshot provided duplicate delayed-start observations for one service.'
        }
        $delayByService[$row.entity] = $row
    }
    $expectedDelayCounts = @{
        configuredAutomaticServices = $automatic.Count
        delayEnabled = 0
        delayDisabled = 0
        delayUnavailable = 0
    }
    foreach ($row in $automatic) {
        $delayRow = $delayByService[$row.entity]
        if ($null -eq $delayRow -or $delayRow.valueStatus -cne 'Present' -or $delayRow.value -isnot [bool]) {
            $expectedDelayCounts.delayUnavailable++
        } elseif ($delayRow.value) {
            $expectedDelayCounts.delayEnabled++
        } else {
            $expectedDelayCounts.delayDisabled++
        }
    }
    foreach ($field in $expectedDelayCounts.Keys) {
        $row = @($serviceObservations | Where-Object { $_.entity -ceq 'scm:delayedStartCoverage' -and $_.field -ceq $field })
        if ($row.Count -ne 1 -or $row[0].valueStatus -cne 'Present' -or $row[0].unit -cne 'count' -or
            $row[0].evidenceType -cne 'Inferred' -or $row[0].value -ne $expectedDelayCounts[$field]) {
            throw 'The aggregate automatic-start delay coverage did not match detailed hosted SCM observations.'
        }
    }
    if ($automatic.Count -gt 0) {
        Write-Host "Verified aggregate delayed-start coverage across $($automatic.Count) sampled automatic services."
    } else {
        Write-Host 'No automatic services were comparable on this hosted fixture; only the zero-row contract was checked.'
    }

    # The scanner itself remains alive throughout its process snapshot and is always visible to itself.
    $stage = 'Process inventory'
    $scannerProcess = $observationsByModule['10'] | Where-Object {
        $_.field -eq 'processId' -and $_.value -eq $fields['pid']
    }
    $scannerWorkingSet = $observationsByModule['10'] | Where-Object {
        $_.entity -eq $scannerProcess.entity -and $_.field -eq 'workingSet'
    }
    if (!$scannerProcess -or $scannerWorkingSet.valueStatus -ne 'Present' -or
        $scannerWorkingSet.value -le 0 -or $scannerWorkingSet.unit -ne 'bytes') {
        throw 'Process inventory did not contain the scanner and its working set.'
    }

    $stage = 'Hosted process thread-count coverage'
    $processRows = $observationsByModule['10']
    $threadRows = @($processRows | Where-Object { $_.field -ceq 'threadCount' })
    $processCount = @($processRows | Where-Object { $_.field -ceq 'processId' }).Count
    $threadSource = 'Process.Threads.Count'
    if ($threadRows.Count -ne $processCount -or $processCount -le 0) {
        throw 'Thread coverage did not contain one field per sampled process.'
    }
    $expectedThreads = @{ threadCountReported = 0; threadCountDenied = 0; threadCountUnresolved = 0 }
    foreach ($row in $threadRows) {
        if ($row.source -cne $threadSource -or $row.unit -cne 'count') {
            throw 'Thread-count observation did not preserve units and source.'
        }
        switch -CaseSensitive ($row.valueStatus) {
            'Present' {
                if (($row.value -isnot [int] -and $row.value -isnot [long]) -or $row.value -lt 0) {
                    throw 'A present thread count was not a nonnegative integer.'
                }
                $expectedThreads.threadCountReported++
            }
            'NotAccessible' {
                if ($null -ne $row.value) { throw 'A denied thread count had a value.' }
                $expectedThreads.threadCountDenied++
            }
            'Unresolved' {
                if ($null -ne $row.value) { throw 'An unresolved thread count had a value.' }
                $expectedThreads.threadCountUnresolved++
            }
            default { throw 'Unsupported thread-count evidence status.' }
        }
    }
    $scannerThreadCount = @($threadRows | Where-Object { $_.entity -ceq $scannerProcess.entity })
    if ($scannerThreadCount.Count -ne 1 -or $scannerThreadCount[0].valueStatus -cne 'Present' -or
        $scannerThreadCount[0].value -le 0) {
        throw 'The scan did not observe a positive thread count for itself.'
    }
    foreach ($field in $expectedThreads.Keys) {
        $summary = @($processRows | Where-Object { $_.entity -ceq 'process:coverage' -and $_.field -ceq $field })
        if ($summary.Count -ne 1 -or $summary[0].valueStatus -cne 'Present' -or $summary[0].unit -cne 'count' -or
            $summary[0].source -cne $threadSource -or $summary[0].value -ne $expectedThreads[$field]) {
            throw 'Thread-count aggregate did not match the same hosted process snapshot.'
        }
    }
    Write-Host "Verified thread-count evidence across $processCount hosted process snapshot rows."

    $stage = 'Offline certificate trust scope'
    foreach ($field in @('chainTrustEvaluation', 'revocationEvaluation')) {
        $scope = @($observationsByModule['17'] | Where-Object {
            $_.entity -ceq 'X509Store:LocalMachine/Root' -and $_.field -ceq $field
        })
        if ($scope.Count -ne 1 -or $scope[0].valueStatus -cne 'NotCollected' -or
            $null -ne $scope[0].value -or $scope[0].evidenceType -cne 'Configured' -or
            $scope[0].source -cne 'EMI offline public-certificate inventory policy') {
            throw 'The Windows package did not report unchecked trust and revocation separately from expiry.'
        }
    }
    Write-Host 'Verified explicit unchecked chain trust and revocation in the hosted offline report.'

    $stage = 'Certificate inventory'
    $rootFingerprints = $observationsByModule['17'] | Where-Object {
        $_.field -eq 'sha256' -and $_.entity -like 'X509Store:LocalMachine/Root/*' -and
        $_.value -match '^[A-Fa-f0-9]{64}$'
    }
    $rootCertificate = Get-ChildItem Cert:\LocalMachine\Root | Where-Object {
        @($_.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' }).Count -eq 1
    } | Select-Object -First 1
    if (!$rootCertificate) { throw 'The Windows smoke fixture requires a local-machine root certificate with Basic Constraints.' }
    try {
        $rootFingerprint = $rootCertificate.GetCertHashString([System.Security.Cryptography.HashAlgorithmName]::SHA256)
        $rootEntry = $observationsByModule['17'] | Where-Object {
            $_.entity -eq "X509Store:LocalMachine/Root/$rootFingerprint"
        }
        $signature = $rootEntry | Where-Object { $_.field -eq 'signatureAlgorithmOid' }
        $publicKey = $rootEntry | Where-Object { $_.field -eq 'publicKeyAlgorithmOid' }
        if ($signature.value -ne $rootCertificate.SignatureAlgorithm.Value -or
            $publicKey.value -ne $rootCertificate.GetKeyAlgorithm()) {
            throw 'Certificate algorithm OIDs did not match the Windows root store.'
        }

        if ($rootFingerprints.value -notcontains $rootFingerprint) {
            throw 'Certificate inventory did not match the Windows root store.'
        }

        $stage = 'Public certificate interval and version coverage'
        $notBefore = ([DateTimeOffset]$rootCertificate.NotBefore).ToUniversalTime()
        $notAfter = ([DateTimeOffset]$rootCertificate.NotAfter).ToUniversalTime()
        $duration = @($rootEntry | Where-Object { $_.field -ceq 'declaredValidityDuration' })
        if ($duration.Count -ne 1 -or $duration[0].unit -cne 'seconds' -or
            $duration[0].source -cne 'X509Store:LocalMachine/Root; certificate date interval' -or
            $duration[0].evidenceType -cne 'Inferred') {
            throw 'The public certificate duration did not preserve units and date provenance.'
        }
        if ($notAfter -ge $notBefore) {
            if ($duration[0].valueStatus -cne 'Present' -or $null -eq $duration[0].value -or
                $duration[0].value -ne ($notAfter - $notBefore).TotalSeconds) {
                throw 'The public certificate duration did not match the selected Windows certificate.'
            }
        } elseif ($duration[0].valueStatus -cne 'Unresolved' -or $null -ne $duration[0].value) {
            throw 'An inverted certificate interval had an observed duration.'
        }
        $versionTotal = 0
        $expectedVersionField = if ($rootCertificate.Version -in @(1, 2, 3)) {
            "x509Version$($rootCertificate.Version)Count"
        } else { 'x509VersionUnavailableCount' }
        foreach ($field in @('x509VersionUnavailableCount', 'x509Version1Count', 'x509Version2Count', 'x509Version3Count')) {
            $bucket = @($observationsByModule['17'] | Where-Object {
                $_.entity -ceq 'X509Store:LocalMachine/Root' -and $_.field -ceq $field
            })
            if ($bucket.Count -ne 1 -or $bucket[0].valueStatus -cne 'Present' -or $bucket[0].unit -cne 'count' -or
                $bucket[0].source -cne 'X509Store:LocalMachine/Root; X509Certificate2.Version' -or
                ($bucket[0].value -isnot [int] -and $bucket[0].value -isnot [long]) -or $bucket[0].value -lt 0 -or
                ($field -ceq $expectedVersionField -and $bucket[0].value -lt 1)) {
                throw 'Root-store certificate version coverage did not include the expected selected-certificate bucket.'
            }
            $versionTotal += $bucket[0].value
        }
        if ($versionTotal -ne @($rootFingerprints).Count) {
            throw 'Root-store certificate version coverage did not partition the sampled certificates.'
        }
        Write-Host 'Verified the selected public certificate interval and root-store version coverage.'
        $stage = 'Certificate Basic Constraints'

        $extension = $rootCertificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' }
        $decoded = [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new()
        $decoded.CopyFrom($extension)
        $constraintSource = 'X509Store:LocalMachine/Root; X.509 Basic Constraints (2.5.29.19)'
        $ca = @($rootEntry | Where-Object { $_.field -eq 'basicConstraintsCa' })
        $pathLength = @($rootEntry | Where-Object { $_.field -eq 'basicConstraintsPathLength' })
        if ($ca.Count -ne 1 -or $pathLength.Count -ne 1 -or $ca[0].valueStatus -cne 'Present' -or
            $ca[0].source -cne $constraintSource -or $pathLength[0].source -cne $constraintSource -or
            $ca[0].value -isnot [bool] -or $ca[0].value -ne $decoded.CertificateAuthority -or
            $pathLength[0].unit -cne 'count') {
            throw 'Certificate Basic Constraints flags or provenance did not match the Windows root store.'
        }
        if ($decoded.HasPathLengthConstraint) {
            if ($pathLength[0].valueStatus -cne 'Present' -or
                ($pathLength[0].value -isnot [int] -and $pathLength[0].value -isnot [long]) -or
                $pathLength[0].value -ne $decoded.PathLengthConstraint) {
                throw 'Declared certificate path length did not match the Windows root store.'
            }
        }
        elseif ($pathLength[0].valueStatus -cne 'Missing' -or $null -ne $pathLength[0].value) {
            throw 'An absent certificate path length must remain missing.'
        }
        Write-Host 'Verified declared certificate Basic Constraints against the Windows root store.'
    }
    finally {
        $rootCertificate.Dispose()
    }

    $stage = 'Startup registry metadata'
    $startupSource = 'Registry:HKLM (64-bit view)\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
    $startup = $observationsByModule['21'] | Where-Object { $_.source -eq $startupSource }
    $startupCount = $startup | Where-Object { $_.field -eq 'registrationCount' }
    $startupKey = Get-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -ErrorAction SilentlyContinue
    if ($startupKey) {
        $expectedCount = @($startupKey.GetValueNames() | Where-Object { $_ }).Count
        if ($startupCount.valueStatus -ne 'Present' -or $startupCount.value -ne [Math]::Min($expectedCount, 256)) {
            throw 'Startup registry count did not match the local Run key.'
        }
    }
    elseif ($startupCount.valueStatus -ne 'Missing') {
        throw 'An absent local Run key was not reported as missing.'
    }

    $stage = 'Windows security posture'
    $posture = $observationsByModule['22']
    $enableLua = $posture | Where-Object { $_.field -eq 'configuredEnableLua' }
    $expectedLua = (Get-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').GetValue('EnableLUA')
    if ($enableLua.evidenceType -ne 'Configured' -or $enableLua.classification -ne 'Restricted' -or
        ($expectedLua -in @(0, 1) -and ($enableLua.valueStatus -ne 'Present' -or $enableLua.value -ne ($expectedLua -eq 1)))) {
        throw 'UAC posture did not match the Windows registry.'
    }
    $secureBoot = $posture | Where-Object { $_.field -eq 'registryReportedEnabled' }
    if ($secureBoot.evidenceType -ne 'Observed' -or $secureBoot.classification -ne 'Restricted' -or
        ($secureBoot.valueStatus -eq 'Present' -and $secureBoot.value -isnot [bool])) {
        throw 'Secure Boot registry evidence was missing or malformed.'
    }

    $stage = 'Windows restart markers'
    $restart = $observationsByModule['23']
    $updateMarker = $restart | Where-Object { $_.field -eq 'windowsUpdateRebootMarker' }
    $expectedUpdateMarker = Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    if ($updateMarker.valueStatus -ne 'Present' -or $updateMarker.value -isnot [bool] -or
        $updateMarker.value -ne $expectedUpdateMarker) {
        throw 'Windows Update restart marker did not match the registry observation.'
    }

    $stage = 'Local Windows shares'
    $shareObservations = $observationsByModule['24']
    $shareCount = $shareObservations | Where-Object { $_.field -eq 'observedShareCount' }
    $shareNames = @($shareObservations | Where-Object { $_.field -eq 'name' })
    if ($shareCount.valueStatus -eq 'Present' -and $shareCount.value -ne $shareNames.Count) {
        throw 'Reported share count did not match the observed names.'
    }
    if ($shareNames | Where-Object { $_.classification -ne 'Restricted' }) {
        throw 'Share metadata was not marked Restricted.'
    }
    $ipc = Get-SmbShare -Name 'IPC$' -ErrorAction SilentlyContinue
    if ($ipc -and $shareNames.value -notcontains 'IPC$') {
        throw 'Windows share inventory did not include the local IPC share.'
    }

    $stage = 'Local SCM driver services'
    $driverObservations = $observationsByModule['26']
    $driverCount = $driverObservations | Where-Object { $_.field -eq 'observedDriverCount' }
    $driverNames = @($driverObservations | Where-Object { $_.field -eq 'name' })
    if ($driverCount.value -le 0 -or $driverCount.value -ne $driverNames.Count) {
        throw 'Reported SCM driver count did not match the observed drivers.'
    }
    $acpi = Get-CimInstance -ClassName Win32_SystemDriver -Filter "Name='ACPI'" -Property Name,State
    if ($acpi) {
        $driverState = $driverObservations | Where-Object { $_.entity -eq "driver:$($acpi.Name)" -and $_.field -eq 'state' }
        if ($driverState.value -ne $acpi.State) {
            throw 'Observed ACPI driver state did not match the local operating system.'
        }
    }

    $stage = 'Remote Desktop configuration'
    $remoteAccess = $observationsByModule['27']
    $port = $remoteAccess | Where-Object { $_.entity -eq 'rdp.local' -and $_.field -eq 'configuredPort' }
    $listenerKey = Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
    $expectedPort = $listenerKey.GetValue('PortNumber')
    if ($port.evidenceType -ne 'Configured' -or $port.classification -ne 'Restricted' -or
        ($expectedPort -is [int] -and $expectedPort -ge 1 -and $expectedPort -le 65535 -and
         ($port.valueStatus -ne 'Present' -or $port.value -ne $expectedPort))) {
        throw 'Remote Desktop configured port did not match its registry source.'
    }

    $stage = 'Remote Desktop local listener and untested reachability'
    $localListener = $remoteAccess | Where-Object { $_.entity -eq 'rdp.local' -and $_.field -eq 'configuredPortTcpListening' }
    $reachability = $remoteAccess | Where-Object { $_.entity -eq 'rdp.local' -and $_.field -eq 'remoteReachability' }
    if (@($localListener).Count -ne 1 -or $localListener.evidenceType -ne 'Observed' -or
        $localListener.classification -ne 'Restricted' -or
        @($reachability).Count -ne 1 -or $reachability.valueStatus -ne 'NotVerified' -or
        $reachability.evidenceType -ne 'NotChecked' -or $null -ne $reachability.value) {
        throw 'Remote access did not separate observed local listening from untested remote reachability.'
    }
    if ($expectedPort -is [int] -and $expectedPort -ge 1 -and $expectedPort -le 65535) {
        if ($localListener.valueStatus -ne 'Present' -or $localListener.value -isnot [bool]) {
            throw 'The Windows fixture did not produce the expected passive TCP snapshot.'
        }
        # A local table read only: do not open a socket or reveal endpoint addresses in test output.
        $tcpSnapshot = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()
        $hasListener = @($tcpSnapshot | Where-Object { $_.Port -eq $expectedPort }).Count -gt 0
        if ($localListener.value -ne $hasListener) {
            throw 'Remote Desktop local listening did not match the passive TCP table in this fixture.'
        }
    }
    elseif ($localListener.valueStatus -ne 'Unresolved' -or $null -ne $localListener.value) {
        throw 'An unavailable configured port must not imply a failed or successful local listener.'
    }
    Write-Host 'Remote Desktop local listener and untested reachability verified.'

    $stage = 'Processor virtualization capabilities'
    foreach ($field in @('secondLevelAddressTranslationReported', 'firmwareVirtualizationReported')) {
        $feature = $observationsByModule['28'] | Where-Object { $_.field -eq $field }
        if ($feature.value -isnot [bool] -or $feature.source -notlike 'IsProcessorFeaturePresent*') {
            throw 'Windows did not report the expected processor capability observation.'
        }
    }

    $stage = 'Registered shared .NET runtime'
    $entity = 'sharedRuntime:x64/Microsoft.NETCore.App/32-bit'
    $runtimeObservations = $observationsByModule['31']
    $runtimeCount = $runtimeObservations | Where-Object { $_.entity -eq $entity -and $_.field -eq 'registrationCount' }
    $registry = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,
        [Microsoft.Win32.RegistryView]::Registry32)
    try {
        $runtimeKey = $registry.OpenSubKey('SOFTWARE\dotnet\Setup\InstalledVersions\x64\sharedfx\Microsoft.NETCore.App')
        if ($runtimeKey) {
            try {
                $knownVersion = $runtimeKey.GetValueNames() | Where-Object { $_ -match '^\d+\.\d+\.\d+$' } | Select-Object -First 1
                $reported = $runtimeObservations | Where-Object {
                    $_.entity -like "$entity/*" -and $_.field -eq 'registeredVersion'
                }
                if ($runtimeCount.valueStatus -ne 'Present' -or
                    ($knownVersion -and $reported.value -notcontains $knownVersion)) {
                    throw 'Shared runtime evidence did not match the installer registry.'
                }
            }
            finally {
                $runtimeKey.Dispose()
            }
        }
        elseif ($runtimeCount.valueStatus -ne 'Missing') {
            throw 'An absent shared runtime registry key was not reported as missing.'
        }
    }
    finally {
        $registry.Dispose()
    }

    $stage = 'Registered SDK installer evidence'
    $sdkRegistry = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,
        [Microsoft.Win32.RegistryView]::Registry32)
    try {
        $observedSdkScopes = 0
        foreach ($architecture in @('x86', 'x64', 'arm64')) {
            $sdkPath = "SOFTWARE\dotnet\Setup\InstalledVersions\$architecture\sdk"
            $sdkEntity = "registeredSdk:$architecture"
            $coverage = @($runtimeObservations | Where-Object {
                $_.entity -eq $sdkEntity -and $_.field -eq 'sdkRegistrationCoverage'
            })
            $count = @($runtimeObservations | Where-Object {
                $_.entity -eq $sdkEntity -and $_.field -eq 'sdkRegistrationCount'
            })
            $rows = @($runtimeObservations | Where-Object {
                $_.entity -like "$sdkEntity/*" -and $_.field -eq 'registeredSdkVersion'
            })
            $source = "Registry:HKLM\$sdkPath (32-bit view)"
            if ($coverage.Count -ne 1 -or $count.Count -ne 1 -or $count[0].unit -cne 'count' -or
                @(($coverage + $count + $rows) | Where-Object {
                    $_.source -cne $source -or $_.evidenceType -cne 'Configured'
                }).Count -ne 0) {
                throw 'SDK evidence lost scope, units or installer provenance.'
            }
            $majorRows = @($runtimeObservations | Where-Object {
                $_.entity -like "$sdkEntity/major:*" -and $_.field -ceq 'sdkMajorRegisteredVersionCount'
            })
            $majorSummary = @($runtimeObservations | Where-Object {
                $_.entity -ceq $sdkEntity -and $_.field -ceq 'sdkRegisteredMajorCount'
            })
            $unclassifiableSummary = @($runtimeObservations | Where-Object {
                $_.entity -ceq $sdkEntity -and $_.field -ceq 'sdkMajorUnclassifiableVersionCount'
            })
            if ($majorSummary.Count -ne 1 -or $unclassifiableSummary.Count -ne 1 -or
                @(($majorRows + $majorSummary + $unclassifiableSummary) | Where-Object {
                    $_.source -cne $source -or $_.unit -cne 'count' -or $_.evidenceType -cne 'Inferred'
                }).Count -ne 0) {
                throw 'SDK major-version evidence lost architecture scope or provenance.'
            }
            if ($coverage[0].value -in @('Complete', 'Partial')) {
                $majors = @{}
                $unclassifiable = 0
                foreach ($sdkRow in $rows) {
                    [int]$major = 0
                    $firstSegment = ([string]$sdkRow.value).Split('.')[0]
                    if ([int]::TryParse($firstSegment, [System.Globalization.NumberStyles]::None,
                        [System.Globalization.CultureInfo]::InvariantCulture, [ref]$major)) {
                        $majors[$major] = 1 + [int]$majors[$major]
                    } else { $unclassifiable++ }
                }
                if ($majorRows.Count -ne $majors.Count -or $majorSummary[0].valueStatus -cne 'Present' -or
                    $unclassifiableSummary[0].valueStatus -cne 'Present' -or
                    $majorSummary[0].value -ne $majors.Count -or $unclassifiableSummary[0].value -ne $unclassifiable) {
                    throw 'SDK major-version summary did not partition the sampled declared versions.'
                }
                foreach ($major in $majors.Keys) {
                    $bucket = @($majorRows | Where-Object { $_.entity -ceq "$sdkEntity/major:$major" })
                    if ($bucket.Count -ne 1 -or $bucket[0].valueStatus -cne 'Present' -or $bucket[0].value -ne $majors[$major]) {
                        throw 'An architecture-specific SDK major bucket did not match declared version evidence.'
                    }
                }
            } elseif ($majorRows.Count -ne 0 -or $null -ne $majorSummary[0].value -or
                $null -ne $unclassifiableSummary[0].value -or $majorSummary[0].valueStatus -cne $coverage[0].value -or
                $unclassifiableSummary[0].valueStatus -cne $coverage[0].value) {
                throw 'Unavailable SDK scope produced major-version counts.'
            }

            $sdkKey = $sdkRegistry.OpenSubKey($sdkPath)
            if (!$sdkKey) {
                if ($coverage[0].value -cne 'Missing' -or $count[0].valueStatus -cne 'Missing' -or
                    $null -ne $count[0].value -or $rows.Count -ne 0) {
                    throw 'A missing SDK key was not reported as missing.'
                }
                continue
            }
            try {
                $observedSdkScopes++
                $allNames = $sdkKey.GetValueNames()
                if ($allNames.Length -gt 256) {
                    if ($coverage[0].value -cne 'Truncated' -or $count[0].valueStatus -cne 'Truncated' -or $rows.Count -ne 0) {
                        throw 'An oversized SDK key did not yield bounded coverage.'
                    }
                    continue
                }
                $expectedVersions = @($allNames | Where-Object {
                    $_.Length -le 128 -and $_ -cmatch '\A[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?\z' -and
                    $sdkKey.GetValueKind($_) -eq [Microsoft.Win32.RegistryValueKind]::DWord -and $sdkKey.GetValue($_) -eq 1
                })
                $expectedCoverage = if ($expectedVersions.Count -eq $allNames.Length) { 'Complete' } else { 'Partial' }
                if ($coverage[0].value -cne $expectedCoverage -or $count[0].valueStatus -cne 'Present' -or
                    $count[0].value -ne $expectedVersions.Count -or
                    ((@($rows | ForEach-Object value) | Sort-Object) -join ',') -cne (($expectedVersions | Sort-Object) -join ',')) {
                    throw 'SDK version declarations did not match the hosted installer key.'
                }
            }
            finally {
                $sdkKey.Dispose()
            }
        }
        Write-Host "Verified SDK registry coverage on hosted Windows; installed-key scope count: $observedSdkScopes."
        Write-Host "Verified architecture-specific SDK major coverage; readable installer scope count: $observedSdkScopes."
    }
    finally {
        $sdkRegistry.Dispose()
    }

    $stage = 'Windows edition SKU'
    $expectedSku = (Get-CimInstance -ClassName Win32_OperatingSystem -Property OperatingSystemSKU).OperatingSystemSKU
    $sku = $observationsByModule['37'] | Where-Object { $_.field -eq 'editionSku' }
    if ($sku.valueStatus -ne 'Present' -or $sku.value -ne $expectedSku -or $sku.source -ne 'GetProductInfo') {
        throw 'Reported Windows edition SKU did not match the local operating system SKU.'
    }

    $hypervisor = $observationsByModule['28'] | Where-Object { $_.field -eq 'hypervisorPresentReported' }
    if ($hypervisor.value -isnot [bool] -or $hypervisor.valueStatus -ne 'Present' -or
        $hypervisor.source -ne 'CPUID.01H:ECX[31]') {
        throw 'The Windows x64 process did not report CPUID hypervisor presence evidence.'
    }

    $stage = 'Report directory ACL'
    $acl = Get-Acl -LiteralPath $result.output
    $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $rules = $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
    if (!$acl.AreAccessRulesProtected -or $rules.Count -ne 1 -or $rules[0].IdentityReference -ne $sid) {
        throw 'The scan directory ACL was not private.'
    }

    $stage = 'Artifact hashes'
    $manifest = Get-Content -Raw (Join-Path $result.output 'manifest.json') | ConvertFrom-Json
    if ($manifest.classification -ne 'Restricted' -or
        ($manifest.artifacts | Where-Object { $_.classification -ne 'Restricted' })) {
        throw 'Network topology did not classify the report bundle as Restricted.'
    }
    foreach ($artifact in $manifest.artifacts) {
        $path = Join-Path $result.output $artifact.path
        if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $artifact.sha256 -or
            (Get-Item -LiteralPath $path).Length -ne $artifact.sizeBytes) {
            throw "Artifact integrity check failed for $($artifact.path)."
        }
    }
    $stage = 'Fresh HTML dashboard from the published executable'
    $dashboardPath = Join-Path $result.output 'index.html'
    $dashboard = Get-Content -LiteralPath $dashboardPath -Raw -Encoding utf8
    $expectedDashboardMarkers = @(
        'Skip to report overview',
        'Scan overview',
        'Execution coverage',
        'Machine inventory',
        'Drive capacity',
        'Network interfaces &amp; IP',
        'class="wrap dashboard-layout"',
        'class="data-root-link" href="#data-drive-heading"',
        'id="module-navigation"',
        'id="module-filters"',
        'id="module-feedback"',
        "default-src 'none'",
        "script-src 'sha256-",
        'Classification: Restricted'
    )
    foreach ($marker in $expectedDashboardMarkers) {
        if (!$dashboard.Contains($marker, [System.StringComparison]::Ordinal)) {
            throw 'The packaged executable did not generate the current offline HTML dashboard.'
        }
    }

    $binaryDigest = (Get-FileHash -LiteralPath $Executable -Algorithm SHA256).Hash.ToLowerInvariant()
    $dashboardProof = 'Verified newly generated offline HTML dashboard from the win-x64 executable. Executable SHA-256: ' + $binaryDigest
    Write-Host $dashboardProof
    if ($env:GITHUB_STEP_SUMMARY) {
        Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value $dashboardProof
    }

    $stage = 'Validate intact report'
    $validated = & $Executable validate --report $result.output
    if ($LASTEXITCODE -ne 0 -or !($validated | ConvertFrom-Json).valid) {
        throw 'Integrity CLI rejected the intact report.'
    }

    $stage = 'Verify source identity after opt-in workbook export'
    $sourceArtifacts = @('manifest.json', 'checksums.sha256') + @($manifest.artifacts | ForEach-Object { $_.path })
    $sourceHashes = @{}
    foreach ($artifactName in $sourceArtifacts) {
        $sourceHashes[$artifactName] = (Get-FileHash -LiteralPath (Join-Path $result.output $artifactName) -Algorithm SHA256).Hash
    }
    $exportParent = New-Item -ItemType Directory -Path (Join-Path $root.FullName 'smoke-workbook-exports')
    $export = & $Executable review --report $result.output --format coverage-hardware-xlsx --output $exportParent.FullName
    if ($LASTEXITCODE -ne 0) { throw 'Opt-in hardware workbook export failed.' }
    $exportData = $export | ConvertFrom-Json
    if ($exportData.code -cne 'Exported' -or $exportData.classification -cne 'Restricted' -or
        [System.IO.Directory]::GetParent($exportData.output).FullName -ne $exportParent.FullName) {
        throw 'Workbook export scope or classification was not preserved.'
    }
    $checkedExport = & $Executable validate-workbook --export $exportData.output
    if ($LASTEXITCODE -ne 0) { throw 'Workbook export failed integrity validation.' }
    $checkedExportData = $checkedExport | ConvertFrom-Json
    if (!$checkedExportData.valid -or $checkedExportData.classification -cne 'Restricted') {
        throw 'Workbook validation lost source classification.'
    }
    $reopenedManifest = Get-Content -LiteralPath (Join-Path $result.output 'manifest.json') -Raw | ConvertFrom-Json
    $reopenedReport = Get-Content -LiteralPath (Join-Path $result.output 'summary.json') -Raw | ConvertFrom-Json
    if (!$manifest.scanId -or $manifest.scanId -cne $report.scanId -or
        $reopenedManifest.scanId -cne $manifest.scanId -or $reopenedReport.scanId -cne $report.scanId) {
        throw 'Opt-in workbook export must not alter source report identity.'
    }
    foreach ($artifactName in $sourceArtifacts) {
        $afterHash = (Get-FileHash -LiteralPath (Join-Path $result.output $artifactName) -Algorithm SHA256).Hash
        if ($sourceHashes[$artifactName] -cne $afterHash) {
            throw 'Opt-in workbook export must not rewrite source report artifacts or sidecars.'
        }
    }
    Write-Host 'Verified source report identity and artifact bytes after opt-in workbook export.'

    $stage = 'Selected Application event aggregate'
    $eventJson = & $Executable scan --module 18 --confirm-application-events --event-level 2 --output $root.FullName
    if ($LASTEXITCODE -ne 1) { throw 'Application aggregate should report partial retention.' }
    $eventOutput = ($eventJson | ConvertFrom-Json).output
    $eventReport = Get-Content -Raw (Join-Path $eventOutput 'summary.json') | ConvertFrom-Json
    $eventRows = $eventReport.runs[0].result.observations
    if ($eventReport.runs[0].collector.id -ne '18' -or
        ($eventRows | Where-Object field -eq 'queryCoverage').value -notin @('Exhausted','LimitReached') -or
        @($eventRows | Where-Object field -eq 'observedCount').Count -ne 1 -or
        @($eventRows | Where-Object { $_.field -notin @('level','startInclusiveUtc','endExclusiveUtc','queryCoverage','observedCount') }).Count) {
        throw 'Unexpected Application aggregate shape or query failure.'
    }

    $stage = 'Reject changed report'
    Add-Content -LiteralPath (Join-Path $result.output 'index.html') -Value 'Windows smoke integrity fixture'
    $rejected = & $Executable validate --report $result.output
    if ($LASTEXITCODE -ne 4 -or ($rejected | ConvertFrom-Json).code -ne 'ArtifactSizeMismatch') {
        throw 'Integrity CLI did not reject the changed report.'
    }
}
catch {
    $location = $_.InvocationInfo.ScriptLineNumber
    $errorType = $_.Exception.GetType().Name
    $diagnostic = '{0} failed at script line {1} ({2}). Last native exit code {3}.' -f
        $stage, $location, $errorType, $LASTEXITCODE
    Write-Host "::error title=EMI Windows smoke::$diagnostic"
    if ($env:GITHUB_STEP_SUMMARY) {
        Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value "EMI Windows smoke: $diagnostic"
    }
    throw
}
finally {
    if ($root) { Remove-Item -LiteralPath $root.FullName -Recurse -Force }
}

# The expected negative integrity test leaves a nonzero native code in PowerShell.
exit 0
