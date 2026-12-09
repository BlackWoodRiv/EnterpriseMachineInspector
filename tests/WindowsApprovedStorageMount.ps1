Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or
    $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
    $env:GITHUB_REPOSITORY -cne 'BlackWoodRiv/EnterpriseMachineInspector' -or
    $env:GITHUB_REF -cne 'refs/heads/main' -or
    $env:GITHUB_EVENT_NAME -cne 'push' -or
    $env:GITHUB_RUN_ATTEMPT -cne '1' -or
    $env:EMI_ONE_TIME_STORAGE_SCOPE -cne 'WIN-04S-v1' -or
    [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) {
    throw 'The first approved disposable GitHub-hosted run is required.'
}

function Assert-Fixture([bool] $Condition, [string] $Failure) {
    if (-not $Condition) { throw $Failure }
}

$parent = [System.IO.Path]::GetFullPath($env:RUNNER_TEMP)
Assert-Fixture ($parent -match '^[A-Za-z]:\\[A-Za-z0-9_.\\ -]+$') 'Runner temp was not a safe local fixture root.'
for ($ancestor = [System.IO.DirectoryInfo]::new($parent); $null -ne $ancestor; $ancestor = $ancestor.Parent) {
    Assert-Fixture ($ancestor.Exists -and -not ($ancestor.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) 'Runner temp contains a non-directory or reparse component.'
}
$root = Join-Path $parent ('emi-approved-vhd-' + [Guid]::NewGuid().ToString('N'))
Assert-Fixture (-not (Test-Path -LiteralPath $root)) 'Fixture root unexpectedly exists.'
$imagePath = Join-Path $root 'owned-fixture.vhd'
$folderPath = Join-Path $root 'mounted-folder'
$mountPoint = $folderPath + '\'
$diskpartScript = Join-Path $root 'create-only.txt'
$diskpartExe = Join-Path $env:SystemRoot 'System32\diskpart.exe'
$imageAttempted = $false
$folderMounted = $false
$partition = $null
$knownNumber = $null
[void](New-Item -Path $root -ItemType Directory)

function Get-OwnedDisk {
    $image = Get-DiskImage -ImagePath $imagePath
    Assert-Fixture ($image.Attached -and [string]::Equals($image.ImagePath, $imagePath,
        [System.StringComparison]::OrdinalIgnoreCase)) 'The exact owned VHD is not attached.'
    $owned = @($image | Get-Disk)
    Assert-Fixture ($owned.Count -eq 1) 'The exact VHD did not map to a single disk.'
    $disk = $owned[0]
    Assert-Fixture (-not $disk.IsBoot -and -not $disk.IsSystem -and -not $disk.IsOffline -and
        -not $disk.IsReadOnly -and ([string]$disk.BusType -in @('File Backed Virtual', 'FileBackedVirtual', 'Virtual')) -and
        $disk.Size -ge 60MB -and $disk.Size -le 68MB) 'The mapped disk was not the expected writable disposable virtual disk.'
    Assert-Fixture ($null -eq $knownNumber -or $disk.Number -eq $knownNumber) 'The exact VHD disk mapping changed.'
    return $disk
}

try {
    [void](New-Item -Path $folderPath -ItemType Directory)
    Assert-Fixture (-not (Test-Path -LiteralPath $imagePath)) 'Fixture VHD file unexpectedly exists.'
    # DiskPart creates one new file only. It never selects, initializes, or modifies a disk.
    [System.IO.File]::WriteAllText($diskpartScript, ('create vdisk file="' + $imagePath + '" maximum=64 type=fixed' + [Environment]::NewLine),
        [System.Text.Encoding]::ASCII)
    & $diskpartExe /s $diskpartScript | Out-Null
    Assert-Fixture ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $imagePath -PathType Leaf)) 'The new synthetic VHD was not created.'
    Assert-Fixture (-not ((Get-Item -LiteralPath $imagePath).Attributes -band [System.IO.FileAttributes]::ReparsePoint)) 'The owned VHD is a reparse point.'

    $imageAttempted = $true
    [void](Mount-DiskImage -ImagePath $imagePath -Access ReadWrite -NoDriveLetter -PassThru)
    $disk = Get-OwnedDisk
    $knownNumber = $disk.Number
    Assert-Fixture ([string]$disk.PartitionStyle -ceq 'RAW') 'The new owned VHD was not blank.'
    [void](Initialize-Disk -InputObject $disk -PartitionStyle MBR -PassThru -Confirm:$false)
    $partition = New-Partition -InputObject (Get-OwnedDisk) -UseMaximumSize
    Assert-Fixture ($partition.DiskNumber -eq $knownNumber) 'The generated partition does not belong to the owned disk.'
    $null = Get-OwnedDisk
    [void](Format-Volume -Partition $partition -FileSystem NTFS -NewFileSystemLabel 'EMI-FIXTURE' -Force -Confirm:$false)
    $null = Get-OwnedDisk
    [void](Add-PartitionAccessPath -InputObject $partition -AccessPath $mountPoint -Confirm:$false)
    $folderMounted = $true

    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class EmiApprovedNativeMount {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    public static extern bool GetVolumeNameForVolumeMountPointW(string mount, StringBuilder volume, uint capacity);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    public static extern bool GetVolumePathNamesForVolumeNameW(string volume, IntPtr paths, uint capacity, out uint required);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern uint GetDriveTypeW(string mount);
}
'@
    $name = New-Object System.Text.StringBuilder 128
    $ok = [EmiApprovedNativeMount]::GetVolumeNameForVolumeMountPointW($mountPoint, $name, [uint32]$name.Capacity)
    Assert-Fixture $ok 'Windows did not resolve the exact synthetic mount directory.'
    $volumeName = $name.ToString()
    Assert-Fixture ($volumeName -match '^\\\\\?\\Volume\{[0-9a-fA-F-]{36}\}\\$') 'Native volume name did not have the expected local form.'
    $partitionVolume = @($partition | Get-Volume)
    Assert-Fixture ($partitionVolume.Count -eq 1 -and $partitionVolume[0].FileSystemLabel -ceq 'EMI-FIXTURE' -and
        ([string]$partitionVolume[0].Path -ieq $volumeName -or [string]$partitionVolume[0].UniqueId -ieq $volumeName)) 'The mounted volume is not the formatted owned partition.'

    [uint32]$capacity = 1024
    [uint32]$required = 0
    $memory = [System.Runtime.InteropServices.Marshal]::AllocHGlobal([int]$capacity * 2)
    try {
        $ok = [EmiApprovedNativeMount]::GetVolumePathNamesForVolumeNameW($volumeName, $memory, $capacity, [ref]$required)
        Assert-Fixture ($ok -and $required -ge 2 -and $required -le $capacity) 'The bounded native mount inventory did not complete.'
        $text = [System.Runtime.InteropServices.Marshal]::PtrToStringUni($memory, [int]$required)
        $aliases = @($text.Split([char]0) | Where-Object { $_.Length -gt 0 })
    }
    finally { [System.Runtime.InteropServices.Marshal]::FreeHGlobal($memory) }

    Assert-Fixture ($aliases.Count -eq 1 -and $aliases[0] -ieq $mountPoint) 'The native result contained an unexpected alias.'
    $driveLetters = @($aliases | Where-Object { $_ -match '^[A-Za-z]:\\$' }).Count
    $driveKind = [EmiApprovedNativeMount]::GetDriveTypeW($mountPoint)
    Assert-Fixture ($driveLetters -eq 0 -and $driveKind -eq 3) 'Windows did not report the expected directory-only fixed volume.'
    $project = Join-Path $PSScriptRoot 'EMI.StorageMountApproval.Fixtures\EMI.StorageMountApproval.Fixtures.csproj'
    & dotnet run --project $project -c Release -- --normalize-mounted-volume $driveLetters $aliases.Count $driveKind
    Assert-Fixture ($LASTEXITCODE -eq 0) 'Normalized mount evidence did not reach a verified standard report.'
}
finally {
    try {
        if ($folderMounted -and $null -ne $partition) {
            $null = Get-OwnedDisk
            Remove-PartitionAccessPath -InputObject $partition -AccessPath $mountPoint -Confirm:$false
        }
    }
    finally {
        if ($imageAttempted) {
            $image = Get-DiskImage -ImagePath $imagePath
            if ($image.Attached) { [void](Dismount-DiskImage -ImagePath $imagePath) }
            Assert-Fixture (-not (Get-DiskImage -ImagePath $imagePath).Attached) 'The owned virtual disk was not detached.'
        }
        Remove-Item -LiteralPath $root -Recurse -Force
    }
}
Assert-Fixture (-not (Test-Path -LiteralPath $root)) 'The synthetic fixture directory was not removed.'
Write-Output 'EMI_APPROVED_STORAGE_MOUNT_PASSED: targeted native directory-only volume, normalized report and cleanup.'
