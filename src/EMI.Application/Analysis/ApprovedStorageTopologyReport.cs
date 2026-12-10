using System.Globalization;
using EMI.Domain;

namespace EMI.Application.Analysis;

public enum SuppliedStorageCoverage { Complete, Partial, AccessDenied, Unavailable }
public enum SuppliedStorageKind { Physical, Virtual }
public sealed record SuppliedStorageCapture<T>(Guid Scope, Guid Snapshot, DateTimeOffset ObservedAt,
    SuppliedStorageCoverage Coverage, IReadOnlyList<T> Rows) where T : struct;
public readonly record struct SuppliedStorageDisk(Guid Disk, SuppliedStorageKind Kind, ulong CapacityBytes);
public readonly record struct SuppliedStoragePartition(Guid Partition, Guid Disk, ulong OffsetBytes, ulong LengthBytes);
public readonly record struct SuppliedStorageVolumeLink(Guid Volume, Guid Partition);
public sealed record ApprovedStorageTopologyScope(Guid Scope, Guid Snapshot,
    IReadOnlyList<Guid> Disks, IReadOnlyList<Guid> Partitions, IReadOnlyList<Guid> Volumes);

/// <summary>Correlates a bounded flat layout of supplied local storage references. No disk or volume access.</summary>
public static class ApprovedStorageTopologyReport
{
    private const int MaximumScopeEntries = 64, MaximumRows = 256;
    private const string ScopeText = "Supplied approved flat disk, partition and volume evidence only. No disk or filesystem access, mount paths, or inferred live layout.";
    private const string DiskSource = "Approved supplied disk inventory";
    private const string PartitionSource = "Independent approved supplied partition extents";
    private const string VolumeSource = "Independent approved supplied volume association inventory";

    public static Collection Project(ApprovedStorageTopologyScope scope, DateTimeOffset asOf,
        SuppliedStorageCapture<SuppliedStorageDisk>? disks,
        SuppliedStorageCapture<SuppliedStoragePartition>? partitions,
        SuppliedStorageCapture<SuppliedStorageVolumeLink>? volumeLinks)
    {
        ArgumentNullException.ThrowIfNull(scope);
        if (scope.Scope == Guid.Empty || scope.Snapshot == Guid.Empty || asOf == default ||
            !ValidScope(scope.Disks) || !ValidScope(scope.Partitions) || !ValidScope(scope.Volumes))
            return new(RunStatus.Partial, ScopeText, [], "StorageTopologyScopeOrLimit");

        DateTimeOffset reportAt = asOf.ToUniversalTime();
        var rows = new List<Observation>();
        var diskOrdinal = Ordinals(scope.Disks);
        var partitionOrdinal = Ordinals(scope.Partitions);
        var diskCapture = Inspect(disks, DiskSource, "diskCoverage");
        var partitionCapture = Inspect(partitions, PartitionSource, "partitionCoverage");
        var volumeCapture = Inspect(volumeLinks, VolumeSource, "volumeAssociationCoverage");
        bool complete = diskCapture.State == "Complete" && partitionCapture.State == "Complete" && volumeCapture.State == "Complete";

        var validDisks = new Dictionary<Guid, SuppliedStorageDisk>();
        var diskIndex = diskCapture.Rows.ToLookup(row => row.Disk);
        foreach (var id in scope.Disks)
        {
            string entity = Tag("disk", diskOrdinal[id]);
            var observed = diskIndex[id].Distinct().Take(2).ToArray();
            string state = observed.Length switch
            {
                0 => "NotObserved",
                2 => "Ambiguous",
                _ when observed[0].CapacityBytes == 0 || !Enum.IsDefined(observed[0].Kind) => "InvalidEvidence",
                _ => "Observed"
            };
            Add(entity, "recordCoverage", state, DiskSource, diskCapture.At);
            complete &= state == "Observed";
            if (state != "Observed")
                continue;
            var disk = observed[0];
            validDisks.Add(id, disk);
            Add(entity, "diskKind", disk.Kind.ToString(), DiskSource, diskCapture.At);
            Add(entity, "capacityBytes", disk.CapacityBytes, DiskSource, diskCapture.At);
        }

        var partitionIndex = partitionCapture.Rows.ToLookup(row => row.Partition);
        var resolvedPartitions = new Dictionary<Guid, SuppliedStoragePartition>();
        var unverifiedExtents = new Dictionary<Guid, SuppliedStoragePartition>();
        var partitionStates = new Dictionary<Guid, string>();
        foreach (var id in scope.Partitions)
        {
            var result = partitionIndex[id].Distinct().Take(2).ToArray();
            string state = result.Length switch
            {
                0 => "NotObserved",
                2 => "Ambiguous",
                _ when !diskOrdinal.ContainsKey(result[0].Disk) => "DiskNotInApprovedScope",
                _ when !validDisks.ContainsKey(result[0].Disk) => "DiskNotVerified",
                _ when !Comparable(diskCapture.At, partitionCapture.At) => "OutsideComparisonWindow",
                _ when !Fits(result[0], validDisks[result[0].Disk].CapacityBytes) => "ExtentOutsideDisk",
                _ => "Resolved"
            };
            partitionStates.Add(id, state);
            if ((state is "DiskNotVerified" or "OutsideComparisonWindow") &&
                result[0].LengthBytes > 0 && result[0].LengthBytes <= ulong.MaxValue - result[0].OffsetBytes)
                unverifiedExtents.Add(id, result[0]);
            if (state == "Resolved")
                resolvedPartitions.Add(id, result[0]);
        }

        var overlaps = new HashSet<Guid>();
        foreach (var group in resolvedPartitions.Values.GroupBy(partition => partition.Disk))
        {
            var sorted = group.OrderBy(partition => partition.OffsetBytes).ToArray();
            for (int i = 0; i < sorted.Length; i++)
            for (int j = i + 1; j < sorted.Length; j++)
            {
                if (sorted[j].OffsetBytes >= sorted[i].OffsetBytes + sorted[i].LengthBytes)
                    break;
                overlaps.Add(sorted[i].Partition);
                overlaps.Add(sorted[j].Partition);
            }
        }
        foreach (var id in overlaps)
        {
            partitionStates[id] = "OverlappingExtent";
            resolvedPartitions.Remove(id);
        }

        foreach (var id in scope.Partitions)
        {
            string entity = Tag("partition", partitionOrdinal[id]);
            Add(entity, "partitionState", partitionStates[id], PartitionSource, partitionCapture.At, "Inferred");
            if (!resolvedPartitions.TryGetValue(id, out var partition))
            {
                complete = false;
                if (unverifiedExtents.TryGetValue(id, out var extent))
                {
                    Add(entity, "suppliedOffsetBytes", extent.OffsetBytes, PartitionSource, partitionCapture.At);
                    Add(entity, "suppliedLengthBytes", extent.LengthBytes, PartitionSource, partitionCapture.At);
                }
                continue;
            }
            Add(entity, "diskOrdinal", diskOrdinal[partition.Disk], PartitionSource, partitionCapture.At, "Inferred");
            Add(entity, "offsetBytes", partition.OffsetBytes, PartitionSource, partitionCapture.At);
            Add(entity, "lengthBytes", partition.LengthBytes, PartitionSource, partitionCapture.At);
        }

        var volumeIndex = volumeCapture.Rows.ToLookup(row => row.Volume);
        for (int i = 0; i < scope.Volumes.Count; i++)
        {
            string entity = Tag("volume", i + 1);
            var associated = volumeIndex[scope.Volumes[i]].Select(link => link.Partition).Distinct().ToArray();
            bool comparable = Comparable(volumeCapture.At, partitionCapture.At) &&
                Comparable(volumeCapture.At, diskCapture.At);
            var valid = comparable
                ? associated.Where(resolvedPartitions.ContainsKey).Select(id => partitionOrdinal[id]).Order().ToArray()
                : [];
            string state = volumeCapture.State switch
            {
                "Complete" or "Partial" when associated.Length > 0 && !comparable => "OutsideComparisonWindow",
                "Complete" when associated.Length == 0 => "NoAssociationsInCompleteScope",
                "Complete" when valid.Length == associated.Length => "Resolved",
                "Complete" or "Partial" when associated.Length > 0 => "IncompleteAssociations",
                _ => volumeCapture.State
            };
            Add(entity, "volumeAssociationState", state, VolumeSource, volumeCapture.At, "Inferred");
            int suppliedApprovedCount = associated.Count(partitionOrdinal.ContainsKey);
            if (suppliedApprovedCount > valid.Length)
                Add(entity, "suppliedApprovedAssociationCount", suppliedApprovedCount, VolumeSource, volumeCapture.At, "Inferred");
            if (valid.Length > 0)
                Add(entity, "associatedPartitionOrdinals", string.Join(",", valid), VolumeSource, volumeCapture.At, "Inferred");
            if (valid.Length != associated.Length)
                Add(entity, "unresolvedAssociationCount", associated.Length - valid.Length, VolumeSource, volumeCapture.At, "Inferred");
            complete &= state is "Resolved" or "NoAssociationsInCompleteScope";
        }
        return new(complete ? RunStatus.Success : RunStatus.Partial, ScopeText, rows.AsReadOnly());

        (string State, DateTimeOffset At, IReadOnlyList<T> Rows) Inspect<T>(
            SuppliedStorageCapture<T>? capture, string source, string field) where T : struct
        {
            string state = capture switch
            {
                null => "NotCollected",
                { } item when item.Scope != scope.Scope || item.Snapshot != scope.Snapshot => "ScopeMismatch",
                { } item when item.ObservedAt == default || item.ObservedAt > asOf ||
                    !Enum.IsDefined(item.Coverage) || item.Rows is null => "InvalidEvidence",
                { Rows.Count: > MaximumRows } => "LimitExceeded",
                { Coverage: SuppliedStorageCoverage.AccessDenied or SuppliedStorageCoverage.Unavailable, Rows.Count: > 0 } => "InvalidEvidence",
                { } item => item.Coverage.ToString()
            };
            var at = state is "Complete" or "Partial" or "AccessDenied" or "Unavailable"
                ? capture!.ObservedAt.ToUniversalTime() : reportAt;
            Add("storage.approvedTopology", field, state, source, at);
            return (state, at, state is "Complete" or "Partial" ? capture!.Rows : []);
        }

        void Add(string group, string field, object value, string source, DateTimeOffset at, string evidence = "Observed") =>
            rows.Add(new(group, field, value, source, at,
                ValueStatus: "Present", EvidenceType: evidence, Classification: DataClassification.Restricted));
    }

    private static bool ValidScope(IReadOnlyList<Guid> ids) => ids is { Count: > 0 and <= MaximumScopeEntries } &&
        !ids.Contains(Guid.Empty) && ids.Distinct().Count() == ids.Count;
    private static Dictionary<Guid, int> Ordinals(IReadOnlyList<Guid> ids) =>
        ids.Select((id, i) => (id, ordinal: i + 1)).ToDictionary(item => item.id, item => item.ordinal);
    private static string Tag(string kind, int ordinal) =>
        "storage.approvedTopology." + kind + ":" + ordinal.ToString(CultureInfo.InvariantCulture);
    private static bool Comparable(DateTimeOffset first, DateTimeOffset second) =>
        (first - second).Duration() <= TimeSpan.FromMinutes(10);
    private static bool Fits(SuppliedStoragePartition row, ulong capacity) =>
        row.LengthBytes > 0 && row.OffsetBytes <= capacity && row.LengthBytes <= capacity - row.OffsetBytes;
}
