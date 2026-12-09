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

    public static Collection Project(CpuEvidenceCoverage socketCoverage, IReadOnlyList<CpuSocketClaim> sockets,
        CpuEvidenceCoverage cacheCoverage, IReadOnlyList<CpuCacheClaim> caches, IReadOnlyList<CpuClockClaim> clocks,
        DateTimeOffset evidenceAt)
    {
        ArgumentNullException.ThrowIfNull(sockets);
        ArgumentNullException.ThrowIfNull(caches);
        ArgumentNullException.ThrowIfNull(clocks);
        if (evidenceAt == default)
            throw new ArgumentOutOfRangeException(nameof(evidenceAt));
        const string guidance = "Supplied CPU topology and clock samples only; nominal values are not measured frequencies.";
        if (!Enum.IsDefined(socketCoverage) || !Enum.IsDefined(cacheCoverage) ||
            socketCoverage == CpuEvidenceCoverage.Unavailable && sockets.Count > 0 ||
            cacheCoverage == CpuEvidenceCoverage.Unavailable && caches.Count > 0)
            return new(RunStatus.Partial, guidance, [], "InvalidCpuEvidence");
        if (sockets.Count > MaximumSockets || caches.Count > MaximumCaches || clocks.Count > MaximumClocks)
            return new(RunStatus.Partial, guidance, [], "CpuEvidenceLimitExceeded");

        var at = evidenceAt.ToUniversalTime();
        const string topology = "Normalized socket/core declarations";
        const string cacheSource = "Normalized cache inventory";
        const string clockSource = "Normalized declared and observed clock evidence";
        const string cpu = "hardware.cpu";
        var rows = new List<Observation>();

        var socketGroups = sockets.GroupBy(row => row.Socket)
            .Select(group => group.Distinct().Take(2).ToArray()).ToArray();
        int socketsInvalid = socketGroups.Count(group => group.Length != 1 || group[0].Socket == Guid.Empty ||
            group[0].Cores is <= 0 or > 8192 || group[0].LogicalProcessors is <= 0 or > 8192 ||
            (group[0].Cores is int cores && group[0].LogicalProcessors is int logical && logical < cores));
        bool topologyExplicit = socketCoverage != CpuEvidenceCoverage.Unavailable;
        bool usableSockets = topologyExplicit && socketsInvalid == 0 && socketGroups.Length > 0;
        bool socketComplete = usableSockets && socketCoverage == CpuEvidenceCoverage.Complete &&
            socketGroups.All(group => group[0].Cores.HasValue && group[0].LogicalProcessors.HasValue);
        Add(cpu, "socketCoverage", socketComplete ? "Complete" : socketsInvalid > 0 ? "ConflictingOrInvalid"
            : topologyExplicit ? "Partial" : "Unavailable", topology);
        Add(cpu, "observedSocketCount", usableSockets ? socketGroups.Length : null, topology, "count");
        Add(cpu, "physicalCoreCount", socketComplete ? socketGroups.Sum(group => group[0].Cores!.Value) : null,
            topology, "count");
        Add(cpu, "logicalProcessorCount", socketComplete ? socketGroups.Sum(group => group[0].LogicalProcessors!.Value) : null,
            topology, "count");
        Add(cpu, "invalidOrConflictingSocketCount", socketsInvalid, topology, "count");

        var cacheGroups = caches.GroupBy(row => row.Cache).Select(group => group.Distinct().Take(2).ToArray()).ToArray();
        var validCaches = cacheGroups.Where(group => group.Length == 1 && group[0].Cache != Guid.Empty &&
            group[0].Level is >= 1 and <= 4 && group[0].CapacityBytes is null or (> 0 and <= 1_073_741_824L))
            .Select(group => group[0]).ToArray();
        int cachesInvalid = cacheGroups.Length - validCaches.Length;
        bool cacheComplete = cacheCoverage == CpuEvidenceCoverage.Complete && cachesInvalid == 0 &&
            validCaches.All(row => row.CapacityBytes.HasValue);
        Add(cpu, "cacheCoverage", cacheComplete ? "Complete" : cacheCoverage == CpuEvidenceCoverage.Unavailable
            ? "Unavailable" : "Partial", cacheSource);
        Add(cpu, "invalidOrConflictingCacheCount", cachesInvalid, cacheSource, "count");
        foreach (var level in validCaches.GroupBy(row => row.Level).OrderBy(group => group.Key))
        {
            string tag = "hardware.cpu.cache.L" + level.Key.ToString(System.Globalization.CultureInfo.InvariantCulture);
            Add(tag, "cacheRecordCount", level.Count(), cacheSource, "count");
            Add(tag, "knownCapacityCount", level.Count(row => row.CapacityBytes.HasValue), cacheSource, "count");
            Add(tag, "capacityTotal", cacheComplete ? level.Sum(row => row.CapacityBytes!.Value) : null, cacheSource, "bytes");
        }

        var validClocks = clocks.Where(row => Enum.IsDefined(row.Kind) &&
            row.Megahertz is >= 1m and <= 20_000m && row.EvidenceAt != default && row.EvidenceAt <= at).Distinct().ToArray();
        int invalidClocks = clocks.Count(row => !Enum.IsDefined(row.Kind) || row.Megahertz is < 1m or > 20_000m ||
            row.EvidenceAt == default || row.EvidenceAt > at);
        Add(cpu, "invalidClockEvidenceCount", invalidClocks, clockSource, "count");
        foreach (var kind in Enum.GetValues<CpuClockKind>())
        {
            var samples = validClocks.Where(row => row.Kind == kind).ToArray();
            string tag = "hardware.cpu.clock." + kind;
            Add(tag, "clockCoverage", samples.Length == 0 ? "Unavailable" : "Observed", clockSource);
            Add(tag, "sampleCount", samples.Length == 0 ? null : samples.Length, clockSource, "count");
            Add(tag, "minimumFrequency", samples.Length == 0 ? null : samples.Min(row => row.Megahertz), clockSource, "MHz");
            Add(tag, "maximumFrequency", samples.Length == 0 ? null : samples.Max(row => row.Megahertz), clockSource, "MHz");
            Add(tag, "lastEvidenceUtc", samples.Length == 0 ? null : samples.Max(row => row.EvidenceAt).ToUniversalTime(), clockSource);
        }

        bool complete = socketComplete && cacheComplete && invalidClocks == 0 &&
            Enum.GetValues<CpuClockKind>().All(kind => validClocks.Any(row => row.Kind == kind));
        return new(complete ? RunStatus.Success : RunStatus.Partial, guidance, rows.AsReadOnly());

        void Add(string entity, string field, object? value, string source, string? unit = null) =>
            rows.Add(new(entity, field, value, source, at, unit, value is null ? "Unresolved" : "Present", "Inferred",
                Classification: DataClassification.Restricted));
    }
}
