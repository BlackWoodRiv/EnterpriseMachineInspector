using EMI.Domain;

namespace EMI.Application.Analysis;

public enum CpuEvidenceCoverage { Complete, Partial, Unavailable }
public enum CpuClockKind { DeclaredNominal, ObservedSample }
public readonly record struct CpuSocketClaim(Guid Socket, int? Cores, int? LogicalProcessors);
public readonly record struct CpuCacheClaim(Guid Cache, int Level, long? CapacityBytes);
public readonly record struct CpuClockClaim(CpuClockKind Kind, decimal Megahertz, DateTimeOffset EvidenceAt);

/// <summary>Summarizes explicitly supplied CPU evidence without querying the host or retaining hardware identities.</summary>
public static class HardwareCpuEvidenceReport
{
    private const int MaximumSockets = 256;
    private const int MaximumCaches = 1024;
    private const int MaximumClocks = 512;

    public static Collection Project(CpuEvidenceCoverage socketCoverage, IReadOnlyList<CpuSocketClaim>? sockets,
        CpuEvidenceCoverage cacheCoverage, IReadOnlyList<CpuCacheClaim>? caches, IReadOnlyList<CpuClockClaim>? clocks,
        DateTimeOffset evidenceAt, DateTimeOffset? windowStart = null)
    {
        if (evidenceAt == default || windowStart > evidenceAt)
            throw new ArgumentOutOfRangeException(nameof(evidenceAt));
        const string guidance = "Supplied CPU topology and clock samples only; nominal values are not measured frequencies.";
        string socketSourceCoverage = InventorySource(socketCoverage, sockets, MaximumSockets);
        string cacheSourceCoverage = InventorySource(cacheCoverage, caches, MaximumCaches);
        string clockSourceCoverage = clocks is null ? "Unavailable" : clocks.Count > MaximumClocks ? "LimitExceeded" : "Supplied";
        const string limit = "LimitExceeded";
        const string invalid = "InvalidCoverage";
        string? error = new[] { socketSourceCoverage, cacheSourceCoverage, clockSourceCoverage }.Contains(limit)
            ? "CpuEvidenceLimitExceeded"
            : new[] { socketSourceCoverage, cacheSourceCoverage }.Contains(invalid) ? "InvalidCpuEvidence" : null;
        sockets = socketSourceCoverage == "Supplied" ? sockets! : [];
        caches = cacheSourceCoverage == "Supplied" ? caches! : [];
        clocks = clockSourceCoverage == "Supplied" ? clocks! : [];

        var at = evidenceAt.ToUniversalTime();
        const string topology = "Normalized socket/core declarations";
        const string cacheSource = "Normalized cache inventory";
        const string clockSource = "Normalized declared and observed clock evidence";
        const string cpu = "hardware.cpu";
        var rows = new List<Observation>();

        var socketGroups = sockets.GroupBy(row => row.Socket)
            .Select(group => group.Distinct().ToArray()).ToArray();
        int invalidSocketIdentities = socketGroups.Count(group => group[0].Socket == Guid.Empty);
        int socketsInvalid = socketGroups.Count(group => group.Length != 1 || group[0].Socket == Guid.Empty ||
            group[0].Cores is <= 0 or > 8192 || group[0].LogicalProcessors is <= 0 or > 8192 ||
            Contradictory(group[0]));
        bool completeInventory = socketSourceCoverage == "Supplied" &&
            socketCoverage == CpuEvidenceCoverage.Complete && socketGroups.Length > 0;
        var coresBySocket = socketGroups.Select(group => ResolveCount(group, row => row.Cores)).ToArray();
        var logicalBySocket = socketGroups.Select(group => ResolveCount(group, row => row.LogicalProcessors)).ToArray();
        bool coreComplete = completeInventory && coresBySocket.All(value => value.HasValue);
        bool logicalComplete = completeInventory && logicalBySocket.All(value => value.HasValue);
        bool socketComplete = coreComplete && logicalComplete && socketsInvalid == 0;
        Add(cpu, "socketCoverage", socketSourceCoverage != "Supplied" ? socketSourceCoverage :
            socketComplete ? "Complete" : socketsInvalid > 0 ? "ConflictingOrInvalid" : "Partial", topology);
        Add(cpu, "observedSocketCount", socketSourceCoverage == "Supplied" && invalidSocketIdentities == 0 &&
            socketGroups.Length > 0 ? socketGroups.Length : null, topology, "count");
        Add(cpu, "physicalCoreCoverage", DimensionCoverage(coreComplete), topology);
        Add(cpu, "logicalProcessorCoverage", DimensionCoverage(logicalComplete), topology);
        Add(cpu, "physicalCoreCount", coreComplete ? coresBySocket.Sum() : null, topology, "count");
        Add(cpu, "logicalProcessorCount", logicalComplete ? logicalBySocket.Sum() : null, topology, "count");
        Add(cpu, "invalidOrConflictingSocketCount", socketSourceCoverage == "Supplied" ? socketsInvalid : null, topology, "count");

        string DimensionCoverage(bool complete) => socketSourceCoverage != "Supplied" ? socketSourceCoverage :
            complete ? "Complete" : "Partial";

        static bool Contradictory(CpuSocketClaim row) => row.Cores is >= 1 and <= 8192 &&
            row.LogicalProcessors is >= 1 and <= 8192 && row.LogicalProcessors < row.Cores;

        static int? ResolveCount(CpuSocketClaim[] group, Func<CpuSocketClaim, int?> select)
        {
            if (group[0].Socket == Guid.Empty || group.Any(Contradictory))
                return null;
            int? value = select(group[0]);
            return value is >= 1 and <= 8192 && group.All(row => select(row) == value) ? value : null;
        }

        var cacheGroups = caches.GroupBy(row => row.Cache).Select(group => group.Distinct().Take(2).ToArray()).ToArray();
        var validCaches = cacheGroups.Where(group => group.Length == 1 && group[0].Cache != Guid.Empty &&
            group[0].Level is >= 1 and <= 4 && group[0].CapacityBytes is null or (> 0 and <= 1_073_741_824L))
            .Select(group => group[0]).ToArray();
        int cachesInvalid = cacheGroups.Length - validCaches.Length;
        bool cacheComplete = cacheSourceCoverage == "Supplied" && cacheCoverage == CpuEvidenceCoverage.Complete && validCaches.Length > 0 && cachesInvalid == 0 &&
            validCaches.All(row => row.CapacityBytes.HasValue);
        Add(cpu, "cacheCoverage", cacheSourceCoverage != "Supplied" ? cacheSourceCoverage : cacheComplete ? "Complete" : "Partial", cacheSource);
        Add(cpu, "invalidOrConflictingCacheCount", cacheSourceCoverage == "Supplied" ? cachesInvalid : null, cacheSource, "count");
        foreach (var level in validCaches.GroupBy(row => row.Level).OrderBy(group => group.Key))
        {
            string tag = "hardware.cpu.cache.L" + level.Key.ToString(System.Globalization.CultureInfo.InvariantCulture);
            Add(tag, "cacheRecordCount", level.Count(), cacheSource, "count");
            Add(tag, "knownCapacityCount", level.Count(row => row.CapacityBytes.HasValue), cacheSource, "count");
            Add(tag, "capacityTotal", cacheSourceCoverage == "Supplied" && cacheCoverage == CpuEvidenceCoverage.Complete &&
                cachesInvalid == 0 && level.All(row => row.CapacityBytes.HasValue) ? level.Sum(row => row.CapacityBytes!.Value) : null, cacheSource, "bytes");
        }

        bool ValidClock(CpuClockClaim row) => Enum.IsDefined(row.Kind) &&
            row.Megahertz is >= 1m and <= 20_000m && row.EvidenceAt != default &&
            row.EvidenceAt <= at && !(row.EvidenceAt < windowStart);
        var validClocks = clocks.Where(ValidClock).Distinct().ToArray();
        int invalidClocks = clocks.Count(row => !ValidClock(row));
        Add(cpu, "clockSourceCoverage", clockSourceCoverage, clockSource);
        Add(cpu, "invalidClockEvidenceCount", clockSourceCoverage == "Supplied" ? invalidClocks : null, clockSource, "count");
        foreach (var kind in Enum.GetValues<CpuClockKind>())
        {
            var samples = validClocks.Where(row => row.Kind == kind).ToArray();
            string tag = "hardware.cpu.clock." + kind;
            int rejected = clocks.Count(row => row.Kind == kind && !ValidClock(row));
            string kindCoverage = clockSourceCoverage != "Supplied" ? clockSourceCoverage :
                rejected > 0 ? samples.Length > 0 ? "Partial" : "Invalid" :
                samples.Length == 0 ? "Unavailable" : "Observed";
            Add(tag, "clockCoverage", kindCoverage, clockSource);
            Add(tag, "sampleCount", samples.Length == 0 ? null : samples.Length, clockSource, "count");
            Add(tag, "rejectedSampleCount", clockSourceCoverage == "Supplied" ? rejected : null, clockSource, "count");
            Add(tag, "minimumFrequency", samples.Length == 0 ? null : samples.Min(row => row.Megahertz), clockSource, "MHz");
            Add(tag, "maximumFrequency", samples.Length == 0 ? null : samples.Max(row => row.Megahertz), clockSource, "MHz");
            Add(tag, "firstEvidenceUtc", samples.Length == 0 ? null : samples.Min(row => row.EvidenceAt).ToUniversalTime(), clockSource);
            Add(tag, "lastEvidenceUtc", samples.Length == 0 ? null : samples.Max(row => row.EvidenceAt).ToUniversalTime(), clockSource);
        }

        bool complete = socketComplete && cacheComplete && invalidClocks == 0 &&
            Enum.GetValues<CpuClockKind>().All(kind => validClocks.Any(row => row.Kind == kind));
        return new(complete ? RunStatus.Success : RunStatus.Partial, guidance, rows.AsReadOnly(), error);

        void Add(string entity, string field, object? value, string source, string? unit = null) =>
            rows.Add(new(entity, field, value, source, at, unit, value is null ? "Unresolved" : "Present", "Inferred",
                Classification: DataClassification.Restricted));
    }
    private static string InventorySource<T>(CpuEvidenceCoverage coverage, IReadOnlyList<T>? rows, int limit) =>
        !Enum.IsDefined(coverage) || (coverage == CpuEvidenceCoverage.Unavailable && rows is { Count: > 0 })
            ? "InvalidCoverage" : rows is null || coverage == CpuEvidenceCoverage.Unavailable ? "Unavailable" :
            rows.Count > limit ? "LimitExceeded" : "Supplied";

}
