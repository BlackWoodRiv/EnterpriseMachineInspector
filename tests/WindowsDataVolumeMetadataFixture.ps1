Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or
    $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
    $env:GITHUB_REPOSITORY -cne 'BlackWoodRiv/EnterpriseMachineInspector' -or
    $env:GITHUB_REF -cne 'refs/heads/main' -or
    $env:GITHUB_EVENT_NAME -cne 'push' -or
    $env:GITHUB_RUN_ATTEMPT -cne '1' -or
    $env:EMI_ONE_TIME_DATA_VOLUME_SCOPE -cne 'DATA-METADATA-INVENTORY-02-v1' -or
    [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) {
    throw 'The explicitly approved first disposable GitHub-hosted run is required.'
}

function Assert-Fixture([bool] $Condition, [string] $Failure) {
    if (-not $Condition) { throw $Failure }
}

$parent = [IO.Path]::GetFullPath($env:RUNNER_TEMP)
Assert-Fixture ($parent -match '^[A-Za-z]:\\[A-Za-z0-9_.\\ -]+$') 'Runner temp was not a safe local fixture root.'
for ($ancestor = [IO.DirectoryInfo]::new($parent); $null -ne $ancestor; $ancestor = $ancestor.Parent) {
    Assert-Fixture ($ancestor.Exists -and -not ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Runner temp contains a non-directory or reparse component.'
}
$windowsDirectory = [Environment]::GetFolderPath([Environment+SpecialFolder]::Windows, [Environment+SpecialFolderOption]::DoNotVerify)
$windowsRoot = [IO.Path]::GetPathRoot($windowsDirectory)
Assert-Fixture ($windowsRoot -match '^[A-Za-z]:\\$') 'Cannot determine the Windows drive for the denial test.'
$project = Join-Path $PSScriptRoot '../src/EMI.Console/EMI.Console.csproj'
$exe = Join-Path $PSScriptRoot '../src/EMI.Console/bin/Release/net10.0/emi.dll'
& dotnet build $project -c Release
Assert-Fixture ($LASTEXITCODE -eq 0) 'Could not build the scanner.'

$root = Join-Path $parent ('emi-approved-data-vhd-' + [Guid]::NewGuid().ToString('N'))
Assert-Fixture (-not [IO.Directory]::Exists($root)) 'Fixture root unexpectedly exists.'
$imagePath = Join-Path $root 'owned-data-fixture.vhd'
$diskpartScript = Join-Path $root 'create-only.txt'
$diskpartExe = Join-Path $windowsDirectory 'System32\diskpart.exe'
$attachAttempted = $false
$knownNumber = $null
[void](New-Item -Path $root -ItemType Directory)
$PSNativeCommandUseErrorActionPreference = $false

function Get-OwnedDisk {
    $image = Get-DiskImage -ImagePath $imagePath
    Assert-Fixture ($image.Attached -and [string]::Equals($image.ImagePath, $imagePath,
        [StringComparison]::OrdinalIgnoreCase)) 'The exact owned VHD is not attached.'
    $owned = @($image | Get-Disk)
    Assert-Fixture ($owned.Count -eq 1) 'The exact VHD did not map to a single disk.'
    $disk = $owned[0]
    Assert-Fixture (-not $disk.IsBoot -and -not $disk.IsSystem -and -not $disk.IsOffline -and
        -not $disk.IsReadOnly -and ([string]$disk.BusType -in @('File Backed Virtual', 'FileBackedVirtual', 'Virtual')) -and
        $disk.Size -ge 60MB -and $disk.Size -le 68MB) 'The mapped disk was not the expected writable disposable virtual disk.'
    Assert-Fixture ($null -eq $knownNumber -or $disk.Number -eq $knownNumber) 'The exact VHD disk mapping changed.'
    return $disk
}

function Read-Inventory([string] $RootToScan, [int] $ExpectedExit) {
    $result = & dotnet $exe scan --module 19 --data-root $RootToScan --confirm-data-metadata --output $root
    Assert-Fixture ($LASTEXITCODE -eq $ExpectedExit) 'Unexpected inventory exit code.'
    $bundle = ($result | ConvertFrom-Json).output
    Assert-Fixture (-not [string]::IsNullOrWhiteSpace($bundle) -and
        [string]::Equals([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($bundle)), $root,
            [StringComparison]::OrdinalIgnoreCase)) 'The scanner did not write the isolated report.'
    $validated = & dotnet $exe validate --report $bundle
    Assert-Fixture ($LASTEXITCODE -eq 0 -and ($validated | ConvertFrom-Json).valid) 'The report bundle did not validate.'
    $json = [IO.File]::ReadAllText([IO.Path]::Combine($bundle, 'summary.json'))
    $html = [IO.File]::ReadAllText([IO.Path]::Combine($bundle, 'index.html'))
    Assert-Fixture (($json + $html) -cnotmatch 'EMI_ROOT_CANARY|EMI_NESTED_CANARY|EMI_ENTRY_CANARY') 'The report exposed a fixture name.'
    $runs = @((ConvertFrom-Json $json).runs)
    Assert-Fixture ($runs.Count -eq 1 -and $runs[0].collector.id -ceq '19') 'Unexpected module coverage.'
    $fields = @{}
    foreach ($row in $runs[0].result.observations) {
        Assert-Fixture ($row.entity -ceq 'fileSystem.dataScope.1' -and -not $fields.ContainsKey($row.field)) 'Unexpected observation identity.'
        $fields.Add($row.field, $row.value)
    }
    return $fields
}

try {
    # DiskPart creates one new file only. It never selects or modifies an existing disk.
    Assert-Fixture (-not [IO.File]::Exists($imagePath)) 'Fixture VHD file unexpectedly exists.'
    [IO.File]::WriteAllText($diskpartScript, ('create vdisk file="' + $imagePath + '" maximum=64 type=fixed' + [Environment]::NewLine),
        [Text.Encoding]::ASCII)
    & $diskpartExe /s $diskpartScript | Out-Null
    Assert-Fixture ($LASTEXITCODE -eq 0 -and [IO.File]::Exists($imagePath)) 'The synthetic VHD was not created.'
    Assert-Fixture (-not ([IO.File]::GetAttributes($imagePath) -band [IO.FileAttributes]::ReparsePoint)) 'The owned VHD is a reparse point.'

    $attachAttempted = $true
    [void](Mount-DiskImage -ImagePath $imagePath -Access ReadWrite -NoDriveLetter -PassThru)
    $disk = Get-OwnedDisk
    $knownNumber = $disk.Number
    Assert-Fixture ([string]$disk.PartitionStyle -ceq 'RAW') 'The new owned VHD was not blank.'
    [void](Initialize-Disk -InputObject $disk -PartitionStyle MBR -PassThru -Confirm:$false)
    $partition = New-Partition -InputObject (Get-OwnedDisk) -UseMaximumSize -AssignDriveLetter
    Assert-Fixture ($partition.DiskNumber -eq $knownNumber -and [string]$partition.DriveLetter -match '^[A-Za-z]$') 'The new partition did not receive an owned letter.'
    $null = Get-OwnedDisk
    [void](Format-Volume -Partition $partition -FileSystem NTFS -NewFileSystemLabel 'EMI-DATA-FIXTURE' -Force -Confirm:$false)

    $ownedPartition = @(Get-Partition -DriveLetter $partition.DriveLetter)
    $null = Get-OwnedDisk
    Assert-Fixture ($ownedPartition.Count -eq 1 -and $ownedPartition[0].DiskNumber -eq $knownNumber -and
        $ownedPartition[0].PartitionNumber -eq $partition.PartitionNumber) 'The letter did not resolve to the owned partition.'
    $volume = @($ownedPartition[0] | Get-Volume)
    Assert-Fixture ($volume.Count -eq 1 -and $volume[0].FileSystemLabel -ceq 'EMI-DATA-FIXTURE') 'Unexpected data volume.'
    $drive = [string]$partition.DriveLetter + ':\'
    Assert-Fixture ($drive -ine $windowsRoot) 'The data and Windows volumes share a letter.'

    # A fixture subroot avoids unrelated automatic NTFS root entries. No pre-existing data is read.
    $data = [IO.Path]::Combine($drive, 'EMI_ROOT_CANARY')
    $nested = [IO.Path]::Combine($data, 'EMI_NESTED_CANARY')
    [void][IO.Directory]::CreateDirectory($nested)
    $backup = [IO.Path]::Combine($data, 'EMI_ENTRY_CANARY.bak')
    $source = [IO.Path]::Combine($nested, 'EMI_ENTRY_CANARY.cs')
    foreach ($file in @($backup, $source)) {
        [IO.File]::Open($file, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None).Dispose()
    }
    $backupTime = [IO.File]::GetLastWriteTimeUtc($backup)
    $sourceTime = [IO.File]::GetLastWriteTimeUtc($source)
    $inventory = Read-Inventory $data 0
    Assert-Fixture ($inventory['dataInventoryCoverage'] -ceq 'CompletedWithinScope' -and
        $inventory['examinedEntryCount'] -eq 3 -and $inventory['observedFileCount'] -eq 2 -and
        $inventory['observedFolderCount'] -eq 1 -and $inventory['inferredFileBackupCount'] -eq 1 -and
        $inventory['inferredFileSourceCount'] -eq 1 -and $inventory['entryLimitReached'] -eq $false) 'The scoped metadata inventory did not match the two files.'
    Assert-Fixture (([IO.FileInfo]::new($backup)).Length -eq 0 -and ([IO.FileInfo]::new($source)).Length -eq 0 -and
        [IO.File]::GetLastWriteTimeUtc($backup) -eq $backupTime -and [IO.File]::GetLastWriteTimeUtc($source) -eq $sourceTime) 'Input metadata changed.'

    # Same-letter denial occurs before resolving or opening the selected directory in the collector.
    $denied = Read-Inventory $windowsRoot 1
    Assert-Fixture ($denied.Count -eq 1 -and $denied['dataInventoryCoverage'] -ceq 'WindowsVolumeExcluded') 'A Windows volume produced unauthorized inventory.'
    Write-Output 'EMI_SCOPED_DATA_VOLUME_REPORT_PASSED'
}
finally {
    if ($attachAttempted) {
        $image = Get-DiskImage -ImagePath $imagePath
        Assert-Fixture ([string]::Equals($image.ImagePath, $imagePath,
            [StringComparison]::OrdinalIgnoreCase)) 'Cleanup refused a different disk image.'
        if ($image.Attached) { [void](Dismount-DiskImage -ImagePath $imagePath) }
        Assert-Fixture (-not (Get-DiskImage -ImagePath $imagePath).Attached) 'The owned virtual disk was not detached.'
    }
    Remove-Item -LiteralPath $root -Recurse -Force
}
Assert-Fixture (-not (Test-Path -LiteralPath $root)) 'The isolated fixtures were not cleaned up.'
Write-Output 'EMI_DATA_VOLUME_METADATA_ACCEPTANCE_PASSED'
