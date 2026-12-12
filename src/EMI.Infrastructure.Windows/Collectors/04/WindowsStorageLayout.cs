using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Bounded local Windows disk layout metadata. Never opens volumes or disk handles.
/// Provider keys are used only in memory; report-local ordinals are not persistent disk identities.</summary>
internal static class WindowsStorageLayout
{
    private const string Namespace = @"root\Microsoft\Windows\Storage";
    private const string DiskSource = "Local WMI MSFT_Disk";
    private const string PartitionSource = "Local WMI MSFT_Partition";
    private const string VolumeSource = "Local WMI MSFT_Volume";
    private const int Limit = WindowsCpuDimmInventory.MaximumRows;
    private static readonly TimeSpan MaximumSkew = TimeSpan.FromMinutes(2);

    internal sealed record Disk(uint? Number, ulong? Size, uint? Style, string? Key = null,
        string? UniqueId = null, uint? UniqueFormat = null, uint? Bus = null);
    internal sealed record Partition(uint? DiskNumber, uint? Number, ulong? Offset, ulong? Size,
        IReadOnlyList<Guid>? VolumeKeys, bool? Offline = null);
    internal sealed record Volume(Guid? Key, string? FileSystem = null);

    internal static IReadOnlyList<Observation> Read(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!OperatingSystem.IsWindows()) return [];
        var disks = WindowsCpuDimmInventory.Query<Disk>(
            "SELECT Number, Size, PartitionStyle, ObjectId, UniqueId, UniqueIdFormat, BusType FROM MSFT_Disk",
            r => new Disk(WindowsDiskInventory.Code((object?)r.Number), WindowsCpuDimmInventory.ToULong((object?)r.Size),
                WindowsDiskInventory.Code((object?)r.PartitionStyle), WindowsStorageBacking.Key((object?)r.Path_.RelPath, "MSFT_Disk"),
                WindowsStorageBacking.Identifier((object?)r.UniqueId), WindowsDiskInventory.Code((object?)r.UniqueIdFormat),
                WindowsDiskInventory.Code((object?)r.BusType)), token, Namespace);
        var diskAt = DateTimeOffset.UtcNow;
        var partitions = WindowsCpuDimmInventory.Query<Partition>(
            "SELECT DiskNumber, PartitionNumber, Offset, Size, AccessPaths, IsOffline FROM MSFT_Partition",
            r => new Partition(WindowsDiskInventory.Code((object?)r.DiskNumber),
                WindowsDiskInventory.Code((object?)r.PartitionNumber), Offset((object?)r.Offset),
                WindowsCpuDimmInventory.ToULong((object?)r.Size), VolumeKeys((object?)r.AccessPaths),
                (object?)r.IsOffline as bool?), token, Namespace);
        var partitionAt = DateTimeOffset.UtcNow;
        var volumes = WindowsCpuDimmInventory.Query<Volume>(
            "SELECT Path, FileSystem FROM MSFT_Volume", r => new Volume(VolumeKey((object?)r.Path),
                WindowsVolumePosture.FileSystem((object?)r.FileSystem)), token, Namespace);
        var volumeAt = DateTimeOffset.UtcNow;
        var layout = Project(disks, partitions, volumes, diskAt, partitionAt, volumeAt, token);
        var posture = WindowsVolumePosture.Read(volumes, partitions, volumeAt, partitionAt, token);
        var backing = WindowsStorageBacking.Read(disks, diskAt, token);
        return layout.Concat(posture).Concat(backing).ToArray();
    }

    internal static ulong? Offset(object? raw) => raw switch
    {
        ulong n when n == 0 => 0UL,
        long n when n == 0 => 0UL,
        uint n when n == 0 => 0UL,
        int n when n == 0 => 0UL,
        ushort n when n == 0 => 0UL,
        "0" => 0UL,
        _ => WindowsCpuDimmInventory.ToULong(raw)
    };

    internal static Guid? VolumeKey(object? raw)
    {
        const string prefix = @"\\?\Volume{";
        if (raw is not string value || value.Length != prefix.Length + 38 ||
            !value.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ||
            !value.EndsWith(@"}\", StringComparison.Ordinal))
            return null;
        return Guid.TryParseExact(value.AsSpan(prefix.Length, 36), "D", out Guid key) &&
            key != Guid.Empty ? key : null;
    }

    internal static IReadOnlyList<Guid>? VolumeKeys(object? raw)
    {
        if (raw is not Array { Rank: 1, Length: <= 32 } items) return null;
        var keys = new HashSet<Guid>();
        foreach (object? item in items)
        {
            if (item is not string { Length: > 0 and <= 1024 }) return null;
            if (VolumeKey(item) is Guid key) keys.Add(key);
        }
        return keys.ToArray();
    }

    internal static IReadOnlyList<Observation> Project(WindowsCpuDimmInventory.Sample<Disk> diskSample,
        WindowsCpuDimmInventory.Sample<Partition> partitionSample, WindowsCpuDimmInventory.Sample<Volume> volumeSample,
        DateTimeOffset diskAt, DateTimeOffset partitionAt, DateTimeOffset volumeAt, CancellationToken token)
    {
        var rows = new List<Observation>();
        var disks = Sample(diskSample, "storage:layout:disks", DiskSource, diskAt);
        var partitions = Sample(partitionSample, "storage:layout:partitions", PartitionSource, partitionAt);
        var volumes = Sample(volumeSample, "storage:layout:volumes", VolumeSource, volumeAt);
        var diskIndex = disks.Select((d, i) => (d, i)).Where(x => x.d.Number.HasValue)
            .ToLookup(x => x.d.Number!.Value);
        var partitionIndex = partitions.Where(p => p.DiskNumber.HasValue && p.Number.HasValue)
            .ToLookup(p => (p.DiskNumber, p.Number));
        var volumeIndex = volumes.Select((v, i) => (v, i)).Where(x => x.v.Key.HasValue)
            .ToLookup(x => x.v.Key!.Value);
        bool diskComparable = (diskAt - partitionAt).Duration() <= MaximumSkew;
        bool volumeComparable = (volumeAt - partitionAt).Duration() <= MaximumSkew;
        bool layoutComplete = diskSample.Coverage == "Observed" && diskSample.Rows.Count <= Limit &&
            partitionSample.Coverage == "Observed" && partitionSample.Rows.Count <= Limit;

        for (int i = 0; i < disks.Length; i++)
        {
            token.ThrowIfCancellationRequested();
            var d = disks[i];
            string id = Tag("disk", i);
            Add(id, "capacityBytes", d.Size is > 0 ? d.Size : null, DiskSource, diskAt, "bytes");
            Add(id, "partitionStyle", d.Style switch { 0 => "RAW", 1 => "MBR", 2 => "GPT", _ => null },
                DiskSource, diskAt);
        }

        for (int i = 0; i < volumes.Length; i++)
        {
            token.ThrowIfCancellationRequested();
            Add(Tag("volume", i), "volumeRecord", "Observed", VolumeSource, volumeAt);
        }

        for (int i = 0; i < partitions.Length; i++)
        {
            token.ThrowIfCancellationRequested();
            var p = partitions[i];
            string id = Tag("partition", i);
            Add(id, "offsetBytes", p.Offset, PartitionSource, partitionAt, "bytes");
            Add(id, "lengthBytes", p.Size is > 0 ? p.Size : null, PartitionSource, partitionAt, "bytes");
            var matched = p.DiskNumber is uint n ? diskIndex[n].Take(2).ToArray() : [];
            bool uniquePartition = p.DiskNumber.HasValue && p.Number is > 0 &&
                partitionIndex[(p.DiskNumber, p.Number)].Count() == 1;
            string link = !uniquePartition ? "AmbiguousOrMissingPartitionKey" :
                !diskComparable ? "OutsideComparisonWindow" :
                !layoutComplete ? "PartialSource" :
                matched.Length != 1 ? "DiskNotUniquelyObserved" :
                !Fits(p, matched[0].d.Size) ? "InvalidOrUnverifiedExtent" :
                HasOverlap(p) ? "OverlappingExtent" : "Resolved";
            Add(id, "diskAssociationState", link, PartitionSource, partitionAt, evidence: "Inferred");
            if (link == "Resolved")
                Add(id, "diskOrdinal", matched[0].i + 1, PartitionSource, partitionAt, "count", "Inferred");

            var keys = p.VolumeKeys;
            string volumeState;
            var links = new List<int>();
            if (!volumeComparable) volumeState = "OutsideComparisonWindow";
            else if (volumeSample.Coverage != "Observed" || volumeSample.Rows.Count > Limit ||
                partitionSample.Coverage != "Observed" || partitionSample.Rows.Count > Limit)
                volumeState = "PartialSource";
            else if (!uniquePartition || link != "Resolved") volumeState = "PartitionNotResolved";
            else if (keys is null || keys.Count > 32) volumeState = "AccessPathEvidenceUnavailable";
            else if (keys.Count == 0) volumeState = "NoVolumeGuidInAccessPaths";
            else
            {
                foreach (Guid key in keys.Distinct())
                {
                    var found = volumeIndex[key].Take(2).ToArray();
                    if (found.Length == 1) links.Add(found[0].i + 1);
                }
                volumeState = links.Count == keys.Distinct().Count() ? "Resolved" : "IncompleteAssociations";
            }
            Add(id, "volumeAssociationState", volumeState, VolumeSource + " and partition access paths",
                volumeAt, evidence: "Inferred");
            if (links.Count > 0)
                Add(id, "associatedVolumeOrdinals", string.Join(",", links.Order()), VolumeSource + " and partition access paths",
                    volumeAt, evidence: "Inferred");
        }
        return rows.AsReadOnly();

        bool HasOverlap(Partition p)
        {
            if (p.Offset is not ulong offset || p.Size is not ulong size || size > ulong.MaxValue - offset)
                return false;
            return partitions.Any(other => !ReferenceEquals(other, p) && other.DiskNumber == p.DiskNumber &&
                other.Offset is ulong start && other.Size is ulong length && length > 0 &&
                length <= ulong.MaxValue - start && start < offset + size && offset < start + length);
        }

        T[] Sample<T>(WindowsCpuDimmInventory.Sample<T> sample, string entity, string source, DateTimeOffset at)
        {
            token.ThrowIfCancellationRequested();
            bool usable = sample.Coverage is "Observed" or "Partial";
            var entries = usable ? sample.Rows.Take(Limit).ToArray() : [];
            string coverage = sample.Coverage == "Observed" && sample.Rows.Count > Limit ? "Partial" : sample.Coverage;
            Add(entity, "inventoryCoverage", coverage, source, at, evidence: "Inferred");
            Add(entity, "observedRecordCount", usable ? entries.Length : null, source, at, "count", "Inferred",
                coverage switch { "Observed" => "Present", "Partial" => "Partial",
                    "AccessDenied" => "NotAccessible", _ => "Unresolved" });
            return entries;
        }

        void Add(string entity, string field, object? value, string source, DateTimeOffset at,
            string? unit = null, string evidence = "Observed", string? status = null) =>
            rows.Add(new(entity, field, value, source, at.ToUniversalTime(), unit,
                ValueStatus: status ?? (value is null ? "Unresolved" : "Present"),
                EvidenceType: value is null ? "NotChecked" : evidence, Classification: DataClassification.Restricted));
    }

    private static bool Fits(Partition p, ulong? capacity) =>
        capacity is ulong total && p.Offset is ulong offset && p.Size is ulong size && size > 0 &&
        offset <= total && size <= total - offset;

    private static string Tag(string kind, int index) => FormattableString.Invariant($"storage:layout:{kind}:{index + 1}");
}
