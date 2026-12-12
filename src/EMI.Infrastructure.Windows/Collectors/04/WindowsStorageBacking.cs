using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Correlates local storage-provider declarations, never opens disk devices or follows WMI references.</summary>
internal static class WindowsStorageBacking
{
    private const string Namespace = @"root\Microsoft\Windows\Storage";
    private const int Limit = WindowsCpuDimmInventory.MaximumRows;
    private const string Source = "Local Storage WMI physical disk and virtual-disk association providers";
    internal sealed record Physical(string? Key, string? UniqueId, uint? Format, ulong? Size, uint? Bus);
    internal sealed record Link(string? Virtual, string? Target);

    internal static IReadOnlyList<Observation> Read(WindowsCpuDimmInventory.Sample<WindowsStorageLayout.Disk> disks,
        DateTimeOffset diskAt, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!OperatingSystem.IsWindows()) return [];
        var physical = WindowsCpuDimmInventory.Query<Physical>(
            "SELECT ObjectId, UniqueId, UniqueIdFormat, Size, BusType FROM MSFT_PhysicalDisk",
            r => new Physical(Key((object?)r.Path_.RelPath, "MSFT_PhysicalDisk"),
                Identifier((object?)r.UniqueId), WindowsDiskInventory.Code((object?)r.UniqueIdFormat),
                WindowsCpuDimmInventory.ToULong((object?)r.Size), WindowsDiskInventory.Code((object?)r.BusType)),
            token, Namespace);
        var physicalAt = DateTimeOffset.UtcNow;
        var diskLinks = WindowsCpuDimmInventory.Query<Link>("SELECT VirtualDisk, Disk FROM MSFT_VirtualDiskToDisk",
            r => new Link(Key((object?)r.VirtualDisk, "MSFT_VirtualDisk"), Key((object?)r.Disk, "MSFT_Disk")),
            token, Namespace);
        var diskLinksAt = DateTimeOffset.UtcNow;
        var physicalLinks = WindowsCpuDimmInventory.Query<Link>(
            "SELECT VirtualDisk, PhysicalDisk FROM MSFT_VirtualDiskToPhysicalDisk",
            r => new Link(Key((object?)r.VirtualDisk, "MSFT_VirtualDisk"),
                Key((object?)r.PhysicalDisk, "MSFT_PhysicalDisk")), token, Namespace);
        return Project(disks, physical, diskLinks, physicalLinks, diskAt, physicalAt, diskLinksAt,
            DateTimeOffset.UtcNow, token);
    }

    // Only canonical local relative paths or paths explicitly rooted in this machine's storage namespace.
    // These are comparison keys only; they are never evaluated or returned.
    internal static string? Key(object? raw, string className, string? localMachine = null)
    {
        if (raw is not string path || path.Length is < 1 or > 2048 || path.Any(char.IsControl)) return null;
        localMachine ??= Environment.MachineName;
        if (path.StartsWith(@"\\", StringComparison.Ordinal))
        {
            string local = @"\\" + localMachine + "\\" + Namespace + ":";
            string dot = @"\\.\" + Namespace + ":";
            if (path.StartsWith(local, StringComparison.OrdinalIgnoreCase)) path = path[local.Length..];
            else if (path.StartsWith(dot, StringComparison.OrdinalIgnoreCase)) path = path[dot.Length..];
            else return null;
        }
        else if (path.StartsWith(Namespace + ":", StringComparison.OrdinalIgnoreCase))
            path = path[(Namespace.Length + 1)..];
        if (!path.StartsWith(className + ".", StringComparison.OrdinalIgnoreCase) || path.Length <= className.Length + 1)
            return null;
        return className + path[className.Length..];
    }

    internal static string? Identifier(object? raw) => raw is string value &&
        value.Length is > 0 and <= 512 && !string.IsNullOrWhiteSpace(value) &&
        !value.Any(char.IsControl) ? value : null;

    internal static IReadOnlyList<Observation> Project(WindowsCpuDimmInventory.Sample<WindowsStorageLayout.Disk> diskSample,
        WindowsCpuDimmInventory.Sample<Physical> physicalSample, WindowsCpuDimmInventory.Sample<Link> diskLinkSample,
        WindowsCpuDimmInventory.Sample<Link> physicalLinkSample, DateTimeOffset diskAt, DateTimeOffset physicalAt,
        DateTimeOffset diskLinksAt, DateTimeOffset physicalLinksAt, CancellationToken token)
    {
        var rows = new List<Observation>();
        var disks = Sample(diskSample, "osDiskCoverage", diskAt);
        var physical = Sample(physicalSample, "physicalDiskCoverage", physicalAt);
        var diskLinks = Sample(diskLinkSample, "virtualToDiskCoverage", diskLinksAt);
        var physicalLinks = Sample(physicalLinkSample, "virtualToPhysicalCoverage", physicalLinksAt);
        bool comparable = new[] { diskAt, physicalAt, diskLinksAt, physicalLinksAt }.Max() -
            new[] { diskAt, physicalAt, diskLinksAt, physicalLinksAt }.Min() <= TimeSpan.FromMinutes(2);
        bool directComparable = (diskAt - physicalAt).Duration() <= TimeSpan.FromMinutes(2);
        bool baseComplete = Complete(diskSample) && Complete(physicalSample);
        bool associationComplete = Complete(diskLinkSample) && Complete(physicalLinkSample) &&
            diskLinks.All(x => x.Virtual is not null && x.Target is not null) &&
            physicalLinks.All(x => x.Virtual is not null && x.Target is not null);
        var physicalIndex = physical.Select((p, i) => (p, i)).Where(x => x.p.Key is not null)
            .ToLookup(x => x.p.Key!, StringComparer.Ordinal);
        for (int i = 0; i < physical.Length; i++)
        {
            token.ThrowIfCancellationRequested();
            string entity = FormattableString.Invariant($"storage:backing:physical:{i + 1}");
            Add(entity, "reportedCapacity", physical[i].Size, physicalAt, "bytes");
            Add(entity, "reportedBus", WindowsDiskInventory.BusLabel(physical[i].Bus), physicalAt);
        }

        for (int i = 0; i < disks.Length; i++)
        {
            token.ThrowIfCancellationRequested();
            var disk = disks[i];
            string entity = FormattableString.Invariant($"storage:layout:disk:{i + 1}");
            var found = new SortedSet<int>();
            string state;
            if (!baseComplete) state = "PartialInventory";
            else if (!directComparable) state = "OutsideComparisonWindow";
            else if (disk.Key is null || disks.Count(x => x.Key == disk.Key) != 1)
                state = "DiskKeyUnresolved";
            else
            {
                var virtualKeys = diskLinks.Where(x => x.Target == disk.Key && x.Virtual is not null)
                    .Select(x => x.Virtual!).Distinct(StringComparer.Ordinal).ToArray();
                if (virtualKeys.Length > 0 || disk.Bus is 14 or 15 or 16)
                {
                    if (!comparable) state = "OutsideComparisonWindow";
                    else if (!associationComplete) state = "PartialAssociationSource";
                    else if (virtualKeys.Length != 1) state = "VirtualDiskNotUniquelyAssociated";
                    else
                    {
                        var targets = physicalLinks.Where(x => x.Virtual == virtualKeys[0])
                            .Select(x => x.Target!).Distinct(StringComparer.Ordinal).ToArray();
                        bool unresolved = false;
                        foreach (var target in targets)
                        {
                            token.ThrowIfCancellationRequested();
                            var matched = physicalIndex[target].Take(2).ToArray();
                            if (matched.Length != 1) unresolved = true;
                            else found.Add(matched[0].i + 1);
                        }
                        state = targets.Length == 0 ? "NoBackingAssociationObserved" :
                            unresolved ? "IncompleteBackingAssociations" : "ProviderBackingAssociations";
                    }
                }
                else if (disk.Bus is 8 or 9 or 6 || WindowsDiskInventory.BusLabel(disk.Bus) is null)
                    state = "ControllerOrBusTopologyUnknown";
                else if (!associationComplete)
                    state = "PartialAssociationSource";
                else if (disk.UniqueId is null || disk.UniqueFormat is null || disk.Size is not > 0 ||
                    disks.Count(x => x.UniqueId == disk.UniqueId && x.UniqueFormat == disk.UniqueFormat) != 1)
                    state = "DirectIdentityUnresolved";
                else
                {
                    // An exact unique provider identifier and format is evidence of a shared declaration,
                    // not proof of bare-metal ownership or an underlying controller's member disks.
                    var candidates = physical.Select((p, index) => (p, index)).Where(x =>
                        x.p.UniqueId == disk.UniqueId && x.p.Format == disk.UniqueFormat).Take(2).ToArray();
                    if (candidates.Length == 1 && candidates[0].p.Size == disk.Size &&
                        candidates[0].p.Key is { } key && physicalIndex[key].Count() == 1 &&
                        candidates[0].p.Bus == disk.Bus)
                    {
                        found.Add(candidates[0].index + 1);
                        state = "SharedProviderIdentity";
                    }
                    else state = "DirectIdentityUnresolved";
                }
            }
            Add(entity, "physicalBackingCoverage", state, physicalLinksAt, evidence: "Inferred");
            if (found.Count > 0)
                Add(entity, "physicalBackingOrdinals", string.Join(",", found), physicalLinksAt, evidence: "Inferred");
        }
        token.ThrowIfCancellationRequested();
        return rows.AsReadOnly();

        T[] Sample<T>(WindowsCpuDimmInventory.Sample<T> sample, string field, DateTimeOffset at)
        {
            token.ThrowIfCancellationRequested();
            string status = sample.Coverage == "Observed" && sample.Rows.Count > Limit ? "Partial" : sample.Coverage;
            Add("storage:backing:coverage", field, status, at, evidence: "Inferred");
            return status is "Observed" or "Partial" ? sample.Rows.Take(Limit).ToArray() : [];
        }

        static bool Complete<T>(WindowsCpuDimmInventory.Sample<T> sample) =>
            sample.Coverage == "Observed" && sample.Rows.Count <= Limit;

        void Add(string entity, string field, object? value, DateTimeOffset at, string? unit = null,
            string evidence = "Observed") =>
            rows.Add(new(entity, field, value, Source, at.ToUniversalTime(), unit,
                ValueStatus: value is null ? "Unresolved" : "Present",
                EvidenceType: value is null ? "NotChecked" : evidence, Classification: DataClassification.Restricted));
    }
}
