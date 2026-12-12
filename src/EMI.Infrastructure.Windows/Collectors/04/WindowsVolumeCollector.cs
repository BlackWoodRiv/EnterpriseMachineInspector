using System.Runtime.InteropServices;
using System.Security;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed partial class WindowsVolumeCollector : ICollector
{
    internal const int MaximumDriveCandidates = 26;
    private const string CoverageEntity = "storage:fixedDriveLetters";
    private static readonly (string Field, uint Flag)[] FileSystemCapabilities =
    [
        ("fileSystemPreservesNameCase", 0x00000002),
        ("fileSystemSupportsUnicodeNames", 0x00000004),
        ("fileSystemSupportsFileCompression", 0x00000010),
        ("fileSystemSupportsSparseFiles", 0x00000040)
    ];

    private readonly Func<bool> isSupported;
    private readonly Func<IEnumerable<VolumeProbe>> enumerate;
    private readonly Func<CancellationToken, IReadOnlyList<Observation>> readVolumeMounts;
    private readonly Func<CancellationToken, IReadOnlyList<Observation>> readLayout;
    private readonly Func<CancellationToken, Task<IReadOnlyList<Observation>>> readActivity;

    public WindowsVolumeCollector() : this(OperatingSystem.IsWindows, EnumerateDriveLetters, WindowsVolumeMountInventory.Read, WindowsStorageLayout.Read, WindowsStorageActivity.ReadAsync)
    {
    }

    internal WindowsVolumeCollector(Func<bool> isSupported, Func<IEnumerable<VolumeProbe>> enumerate,
        Func<CancellationToken, IReadOnlyList<Observation>>? readVolumeMounts = null,
        Func<CancellationToken, IReadOnlyList<Observation>>? readLayout = null,
        Func<CancellationToken, Task<IReadOnlyList<Observation>>>? readActivity = null)
    {
        this.isSupported = isSupported;
        this.enumerate = enumerate;
        this.readVolumeMounts = readVolumeMounts ?? (_ => []);
        this.readLayout = readLayout ?? (_ => []);
        this.readActivity = readActivity ?? (_ => Task.FromResult<IReadOnlyList<Observation>>([]));
    }

    public CollectorDescriptor Descriptor { get; } = new("04", "Storage");

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        cancellationToken.ThrowIfCancellationRequested();
        if (!isSupported())
            return new Collection(RunStatus.NotSupported, "Live collection requires Windows.", []);

        var observations = new List<Observation>();
        var (sampled, coverage) = SampleDriveCandidates(enumerate, cancellationToken);
        // Report the requested drive-letter inventory without invoking a volume probe for any non-fixed root.
        var listed = sampled.Where(volume => volume.Path is [var letter, ':', '\\'] && char.IsAsciiLetter(letter))
            .GroupBy(volume => char.ToUpperInvariant(volume.Path[0])).OrderBy(group => group.Key).ToArray();
        var listedAt = DateTimeOffset.UtcNow;
        foreach (var group in listed)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string entity = $"storage:driveLetter:{group.Key}";
            var types = group.Select(volume => volume.Type).Distinct().Take(2).ToArray();
            DriveType? type = types.Length == 1 && Enum.IsDefined(types[0]) ? types[0] : null;
            observations.Add(new(entity, "listedDriveLetter", group.Key + ":", "System.IO.DriveInfo.Name", listedAt));
            observations.Add(new(entity, "listedDriveType", type?.ToString(), "System.IO.DriveInfo.DriveType",
                listedAt, ValueStatus: type.HasValue ? "Present" : "Unresolved"));
            observations.Add(new(entity, "driveDetailScope", type == DriveType.Fixed ? "FixedDriveMetadataOnly" :
                type.HasValue ? "ListOnlyNoRootAccess" : "TypeUnresolved",
                "Drive enumeration policy", listedAt, EvidenceType: "Inferred"));
        }
        observations.Add(new("storage:driveLetters", "listedDriveLetterCount", listed.Length,
            "System.IO.DriveInfo.Name", listedAt, Unit: "count", EvidenceType: "Inferred"));

        var fixedCount = 0;
        var fileSystemsReported = 0;
        var capacitiesReported = 0;
        int bothReported = 0;
        const string allocationSource = "GetDiskFreeSpaceW sectors per cluster and bytes per sector";
        var allocationCoverage = new Dictionary<string, int>(StringComparer.Ordinal);
        int featureReadsReported = 0, featureReadsDenied = 0, featureReadsSkipped = 0;
        foreach (var volume in sampled)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (volume.Type != DriveType.Fixed)
                continue;

            fixedCount++;
            if (volume.ReadRootReady is { } readReady)
                Read("driveRootReady", () => readReady(), source: "System.IO.DriveInfo.IsReady");
            else
                observations.Add(new Observation(volume.Path, "driveRootReady", null,
                    "System.IO.DriveInfo.IsReady", DateTimeOffset.UtcNow, ValueStatus: "NotCollected"));

            // Drive-root readiness is independent of underlying physical/media and encryption state.
            observations.Add(new Observation(volume.Path, "volumeOnlineState", null, "Not collected",
                DateTimeOffset.UtcNow, ValueStatus: "NotCollected", EvidenceType: "NotChecked"));
            observations.Add(new Observation(volume.Path, "bitLockerProtectionState", null, "Not collected",
                DateTimeOffset.UtcNow, ValueStatus: "NotCollected", EvidenceType: "NotChecked"));

            bool hasFileSystem = Read("fileSystem", volume.FileSystem) is string name && !string.IsNullOrWhiteSpace(name);
            if (hasFileSystem)
                fileSystemsReported++;
            Read("volumeLabel", volume.Label);

            const string capabilitiesSource = "GetVolumeInformationW.lpFileSystemFlags";
            uint? fileSystemFlags = null;
            string capabilitiesStatus = "NotCollected";
            if (volume.ReadFileSystemFlags is { } readFlags)
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    fileSystemFlags = readFlags();
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
                {
                    // Failure is not evidence that the file-system capability is absent.
                }
                capabilitiesStatus = fileSystemFlags.HasValue ? "Present" : "NotAccessible";
            }
            switch (capabilitiesStatus)
            {
                case "Present": featureReadsReported++; break;
                case "NotAccessible": featureReadsDenied++; break;
                default: featureReadsSkipped++; break;
            }
            foreach (var (field, flag) in FileSystemCapabilities)
                observations.Add(new Observation(volume.Path, field,
                    fileSystemFlags is uint flags ? (flags & flag) != 0 : null, capabilitiesSource,
                    DateTimeOffset.UtcNow, ValueStatus: capabilitiesStatus));
            cancellationToken.ThrowIfCancellationRequested();
            string allocationStatus = "NotCollected";
            ulong? allocationBytes = null;
            if (volume.ReadAllocationGeometry is { } readAllocation)
            {
                try
                {
                    if (readAllocation() is { } geometry)
                    {
                        if (geometry.SectorsPerCluster > 0 && geometry.BytesPerSector > 0)
                            allocationBytes = (ulong)geometry.SectorsPerCluster * geometry.BytesPerSector;
                        allocationStatus = allocationBytes.HasValue ? "Present" : "Unresolved";
                    }
                    else
                        allocationStatus = "NotAccessible";
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
                {
                    allocationStatus = "NotAccessible";
                }
            }
            allocationCoverage[allocationStatus] = allocationCoverage.GetValueOrDefault(allocationStatus) + 1;
            observations.Add(new Observation(volume.Path, "allocationUnitBytes", allocationBytes, allocationSource,
                DateTimeOffset.UtcNow, "bytes", allocationStatus, EvidenceType: "Inferred"));

            Read("volumeGuidPath", volume.GuidPath, source: "GetVolumeNameForVolumeMountPointW");
            var capacity = Read("capacity", volume.Capacity, "bytes");
            if (capacity is long positiveCapacity && positiveCapacity > 0)
            {
                capacitiesReported++;
                if (hasFileSystem)
                    bothReported++;
            }
            var free = Read("free", volume.Free, "bytes");
            Read("availableToCaller", volume.AvailableToCaller, "bytes");

            // Free space and capacity are separate samples. Distinguish invalid numbers from missing reads.
            var total = capacity as long?;
            var remaining = free as long?;
            string usageCoverage = total is <= 0 || remaining is < 0 ||
                (total.HasValue && remaining.HasValue && remaining > total) ? "Inconsistent"
                : total.HasValue && remaining.HasValue ? "Comparable"
                : "Incomplete";
            var usageAt = DateTimeOffset.UtcNow;
            observations.Add(new Observation(volume.Path, "capacityEvidence", usageCoverage,
                "DriveInfo.TotalSize and DriveInfo.TotalFreeSpace", usageAt, EvidenceType: "Inferred"));
            double? freeGiB = null, freePercent = null;
            if (usageCoverage == "Comparable" && total is long totalBytes && remaining is long freeBytes)
            {
                observations.Add(new Observation(volume.Path, "used", totalBytes - freeBytes,
                    "DriveInfo.TotalSize - DriveInfo.TotalFreeSpace", usageAt, "bytes",
                    EvidenceType: "Inferred", Confidence: "Medium"));
                const double bytesPerGibibyte = 1_073_741_824;
                freeGiB = freeBytes / bytesPerGibibyte;
                freePercent = 100d * ((double)freeBytes / totalBytes);
            }
            const string freeProjectionSource = "DriveInfo.TotalSize and DriveInfo.TotalFreeSpace";
            observations.Add(new Observation(volume.Path, "freeGiB", freeGiB, freeProjectionSource, usageAt, "GiB",
                freeGiB.HasValue ? "Present" : "Unresolved", EvidenceType: "Inferred", Confidence: "Medium"));
            observations.Add(new Observation(volume.Path, "freePercent", freePercent, freeProjectionSource, usageAt, "percent",
                freePercent.HasValue ? "Present" : "Unresolved", EvidenceType: "Inferred", Confidence: "Medium"));

            object? Read(string field, Func<object?> read, string? unit = null, string source = "System.IO.DriveInfo")
            {
                cancellationToken.ThrowIfCancellationRequested();
                object? value = null;
                string status;
                try
                {
                    value = read();
                    status = value is null ? "NotAccessible" : "Present";
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
                {
                    status = "NotAccessible";
                }

                observations.Add(new Observation(volume.Path, field, value, source, DateTimeOffset.UtcNow, unit, status));
                return value;
            }
        }

        var summaryTime = DateTimeOffset.UtcNow;
        observations.Add(new Observation(CoverageEntity, "driveCandidateCoverage", coverage,
            "System.IO.DriveInfo", summaryTime));
        observations.Add(new Observation(CoverageEntity, "driveCandidatesSampled", sampled.Count,
            "System.IO.DriveInfo", summaryTime, "count"));
        observations.Add(new Observation(CoverageEntity, "fixedDriveLettersSampled", fixedCount,
            "System.IO.DriveInfo", summaryTime, "count"));

        observations.Add(new Observation(CoverageEntity, "fileSystemsReported", fileSystemsReported,
            "System.IO.DriveInfo", summaryTime, "count", EvidenceType: "Inferred"));
        observations.Add(new Observation(CoverageEntity, "fileSystemsUnavailable", fixedCount - fileSystemsReported,
            "System.IO.DriveInfo", summaryTime, "count", EvidenceType: "Inferred"));
        observations.Add(new Observation(CoverageEntity, "positiveCapacitiesReported", capacitiesReported,
            "System.IO.DriveInfo", summaryTime, "count", EvidenceType: "Inferred"));
        observations.Add(new Observation(CoverageEntity, "positiveCapacitiesUnavailable", fixedCount - capacitiesReported,
            "System.IO.DriveInfo", summaryTime, "count", EvidenceType: "Inferred"));

        foreach (var (field, count) in new (string, int)[]
            { ("volumesWithFileSystemAndPositiveCapacity", bothReported),
                ("volumesWithFileSystemOnly", fileSystemsReported - bothReported),
                ("volumesWithPositiveCapacityOnly", capacitiesReported - bothReported),
                ("volumesWithoutFileSystemOrPositiveCapacity", fixedCount - fileSystemsReported - capacitiesReported + bothReported) })
            observations.Add(new Observation(CoverageEntity, field, count, "System.IO.DriveInfo",
                summaryTime, "count", EvidenceType: "Inferred"));

        foreach (var (field, count) in new (string, int)[]
            { ("volumesWithFileSystemFlags", featureReadsReported), ("volumesWithUnreadableFileSystemFlags", featureReadsDenied),
                ("volumesWithoutFileSystemFlagProbe", featureReadsSkipped) })
            observations.Add(new Observation(CoverageEntity, field, count, "GetVolumeInformationW.lpFileSystemFlags",
                summaryTime, "count", EvidenceType: "Inferred"));

        foreach (var status in new[] { "Present", "NotAccessible", "Unresolved", "NotCollected" })
            observations.Add(new Observation(CoverageEntity, "allocationUnit" + status + "VolumeCount",
                allocationCoverage.GetValueOrDefault(status), allocationSource, summaryTime, "count", EvidenceType: "Inferred"));

        cancellationToken.ThrowIfCancellationRequested();
        observations.AddRange(readVolumeMounts(cancellationToken));
        cancellationToken.ThrowIfCancellationRequested();
        observations.AddRange(readLayout(cancellationToken));
        cancellationToken.ThrowIfCancellationRequested();
        observations.AddRange(await readActivity(cancellationToken).ConfigureAwait(false));
        return new Collection(RunStatus.Partial,
            "Mapped drive letters, fixed-root details, mount metadata, provider layout and passive performance and existing snapshot metadata are separate evidence. No folder traversal, generated workload or snapshot operations.", observations);
    }

    private static (List<VolumeProbe> Sampled, string Coverage) SampleDriveCandidates(
        Func<IEnumerable<VolumeProbe>> enumerate, CancellationToken cancellationToken)
    {
        var sampled = new List<VolumeProbe>(MaximumDriveCandidates);
        try
        {
            using var candidates = enumerate().GetEnumerator();
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var hasNext = candidates.MoveNext();
                cancellationToken.ThrowIfCancellationRequested();
                if (!hasNext)
                    return (sampled, "Complete");
                // One lookahead detects an oversized provider without reading any fields on the extra entry.
                if (sampled.Count == MaximumDriveCandidates)
                    return (sampled, "Truncated");
                sampled.Add(candidates.Current);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return (sampled, "NotAccessible");
        }
    }

    private static IEnumerable<VolumeProbe> EnumerateDriveLetters() =>
        DriveInfo.GetDrives().Select(drive => new VolumeProbe(drive.Name, drive.DriveType,
            () => drive.DriveFormat, () => drive.VolumeLabel, () => ReadGuidPath(drive.Name),
            () => drive.TotalSize, () => drive.TotalFreeSpace, () => drive.AvailableFreeSpace,
            () => ReadFileSystemFlags(drive.Name), () => ReadAllocationGeometry(drive.Name), () => drive.IsReady));

    // Allocation unit size uses only this API's geometry, not its free/total cluster counts.
    // https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-getdiskfreespacew
    private static (uint SectorsPerCluster, uint BytesPerSector)? ReadAllocationGeometry(string root) =>
        GetDiskFreeSpace(root, out uint sectors, out uint bytes, out _, out _) ? (sectors, bytes) : null;

    [LibraryImport("kernel32.dll", EntryPoint = "GetDiskFreeSpaceW", StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetDiskFreeSpace(string root, out uint sectorsPerCluster, out uint bytesPerSector,
        out uint freeClusters, out uint totalClusters);

    private static unsafe string? ReadGuidPath(string root)
    {
        // A volume GUID path is a fixed-format root such as \\?\Volume{GUID}\.
        const int length = 64;
        char* buffer = stackalloc char[length];
        return GetVolumeNameForVolumeMountPoint(root, buffer, length) ? new string(buffer) : null;
    }

    private static uint? ReadFileSystemFlags(string root) =>
        GetVolumeInformation(root, 0, 0, 0, 0, out uint flags, 0, 0) ? flags : null;

    // Request only flags. The API does not return the volume serial number, label or file-system string here.
    // https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-getvolumeinformationw
    [LibraryImport("kernel32.dll", EntryPoint = "GetVolumeInformationW", StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetVolumeInformation(string root, nint volumeName, uint volumeNameLength,
        nint volumeSerial, nint maximumComponentLength, out uint fileSystemFlags, nint fileSystemName,
        uint fileSystemNameLength);

    [LibraryImport("kernel32.dll", EntryPoint = "GetVolumeNameForVolumeMountPointW",
        StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool GetVolumeNameForVolumeMountPoint(string root, char* volumePath, uint length);

    internal sealed record VolumeProbe(string Path, DriveType Type, Func<object?> FileSystem, Func<object?> Label,
        Func<object?> GuidPath, Func<object?> Capacity, Func<object?> Free, Func<object?> AvailableToCaller,
        Func<uint?>? ReadFileSystemFlags = null,
        Func<(uint SectorsPerCluster, uint BytesPerSector)?>? ReadAllocationGeometry = null,
        Func<bool?>? ReadRootReady = null);
}
