using EMI.Domain;

namespace EMI.Application.Analysis;

public enum HostSaturationCoverage { NotSampled, AccessDenied, Unavailable, Partial, Complete, Invalid, OutsideWindow }

public readonly record struct HostCpuSaturationSample(HostSaturationCoverage Coverage,
    EventUtcInterval? Window = null, decimal? BusyPercent = null);
public readonly record struct HostMemorySaturationSample(HostSaturationCoverage Coverage,
    DateTimeOffset? CapturedAt = null, ulong? OsUsableBytes = null, ulong? AvailableBytes = null);
public readonly record struct HostDiskSaturationSample(HostSaturationCoverage Coverage,
    EventUtcInterval? Window = null, decimal? BusyPercent = null, decimal? MeanLatencyMilliseconds = null);
public readonly record struct HostSaturationThresholds(decimal? CpuPercent = null, decimal? MemoryPercent = null,
    decimal? DiskPercent = null, decimal? MeanDiskLatencyMilliseconds = null);

/// <summary>Reports normalized supplied host measurements with their own exact windows and units; never reads a host.</summary>
public static class HostSaturationReportEvidence
{
    public static Collection Project(EventUtcInterval requested, HostCpuSaturationSample cpu,
        HostMemorySaturationSample memory, HostDiskSaturationSample disk, HostSaturationThresholds thresholds, DateTimeOffset asOf)
    {
        if (requested.StartUtc == default || requested.EndUtc <= requested.StartUtc || requested.EndUtc > asOf ||
            requested.EndUtc - requested.StartUtc > TimeSpan.FromHours(24))
            throw new ArgumentOutOfRangeException(nameof(requested), "Expected a bounded completed time window.");
        if (!ValidPercent(thresholds.CpuPercent) || !ValidPercent(thresholds.MemoryPercent) ||
            !ValidPercent(thresholds.DiskPercent) || thresholds.MeanDiskLatencyMilliseconds is <= 0)
            throw new ArgumentOutOfRangeException(nameof(thresholds));

        var cpuCoverage = WindowCoverage(cpu.Coverage, cpu.Window, cpu.BusyPercent is not null,
            ValidPercent(cpu.BusyPercent) && cpu.BusyPercent.HasValue, requested);
        var diskCoverage = WindowCoverage(disk.Coverage, disk.Window,
            disk.BusyPercent is not null || disk.MeanLatencyMilliseconds is not null,
            ValidPercent(disk.BusyPercent) && disk.MeanLatencyMilliseconds is null or >= 0 &&
                (disk.BusyPercent is not null || disk.MeanLatencyMilliseconds is not null), requested);
        var memoryCoverage = MemoryCoverage(memory, requested);
        bool showCpu = Observed(cpuCoverage), showDisk = Observed(diskCoverage), showMemory = Observed(memoryCoverage);
        decimal? memoryPercent = showMemory && memory is { OsUsableBytes: > 0 and ulong usable, AvailableBytes: ulong available }
            ? (decimal)(usable - available) * 100m / usable : null;
        var at = asOf.ToUniversalTime();
        const string prefix = "systemHealth.saturation";
        Observation Field(string entity, string field, object? value, string? unit = null) =>
            new(prefix + "." + entity, field, value, "Scoped supplied host measurements", at, unit,
                value is null ? "Unresolved" : "Present", "Inferred");

        bool? Limited(decimal? sample, decimal? threshold, HostSaturationCoverage coverage) =>
            coverage == HostSaturationCoverage.Complete && sample is { } value && threshold is { } limit ? value >= limit : null;

        var rows = new[]
        {
            Field("cpu", "coverage", cpuCoverage.ToString()),
            Field("cpu", "sampleStartUtc", showCpu ? cpu.Window?.StartUtc.ToUniversalTime() : null),
            Field("cpu", "sampleEndExclusiveUtc", showCpu ? cpu.Window?.EndUtc.ToUniversalTime() : null),
            Field("cpu", "meanBusy", showCpu ? cpu.BusyPercent : null, "percent"),
            Field("cpu", "busyAtOrAboveSuppliedThreshold", Limited(cpu.BusyPercent, thresholds.CpuPercent, cpuCoverage)),
            Field("memory", "coverage", memoryCoverage.ToString()),
            Field("memory", "capturedAtUtc", showMemory ? memory.CapturedAt?.ToUniversalTime() : null),
            Field("memory", "osUsableMemory", showMemory ? memory.OsUsableBytes : null, "bytes"),
            Field("memory", "availableMemory", showMemory ? memory.AvailableBytes : null, "bytes"),
            Field("memory", "usedShareOfOsUsable", memoryPercent, "percent"),
            Field("memory", "usedAtOrAboveSuppliedThreshold", Limited(memoryPercent, thresholds.MemoryPercent, memoryCoverage)),
            Field("disk", "coverage", diskCoverage.ToString()),
            Field("disk", "sampleStartUtc", showDisk ? disk.Window?.StartUtc.ToUniversalTime() : null),
            Field("disk", "sampleEndExclusiveUtc", showDisk ? disk.Window?.EndUtc.ToUniversalTime() : null),
            Field("disk", "meanBusy", showDisk ? disk.BusyPercent : null, "percent"),
            Field("disk", "meanLatency", showDisk ? disk.MeanLatencyMilliseconds : null, "milliseconds"),
            Field("disk", "busyAtOrAboveSuppliedThreshold", Limited(disk.BusyPercent, thresholds.DiskPercent, diskCoverage)),
            Field("disk", "latencyAtOrAboveSuppliedThreshold", Limited(disk.MeanLatencyMilliseconds,
                thresholds.MeanDiskLatencyMilliseconds, diskCoverage))
        };
        bool all = cpuCoverage == HostSaturationCoverage.Complete && memoryCoverage == HostSaturationCoverage.Complete &&
            diskCoverage == HostSaturationCoverage.Complete;
        return new(all ? RunStatus.Success : RunStatus.Partial,
            "Scoped CPU and disk intervals plus a RAM snapshot. Threshold comparisons do not establish overall host health.",
            Array.AsReadOnly(rows));
    }

    private static HostSaturationCoverage WindowCoverage(HostSaturationCoverage coverage, EventUtcInterval? window,
        bool hasValues, bool valid, EventUtcInterval requested)
    {
        if (!Observed(coverage))
            return MissingCoverage(coverage, window is not null || hasValues);
        if (!valid || window is not { } actual || actual.StartUtc == default || actual.EndUtc <= actual.StartUtc)
            return HostSaturationCoverage.Invalid;
        if (actual.StartUtc < requested.StartUtc || actual.EndUtc > requested.EndUtc)
            return HostSaturationCoverage.OutsideWindow;
        return coverage == HostSaturationCoverage.Complete && actual == requested
            ? HostSaturationCoverage.Complete : HostSaturationCoverage.Partial;
    }

    private static HostSaturationCoverage MemoryCoverage(HostMemorySaturationSample memory, EventUtcInterval requested)
    {
        if (!Observed(memory.Coverage))
            return MissingCoverage(memory.Coverage, memory.CapturedAt is not null ||
                memory.OsUsableBytes is not null || memory.AvailableBytes is not null);
        if (memory.CapturedAt is not { } at || at == default || memory.OsUsableBytes is not (> 0 and ulong usable) ||
            memory.AvailableBytes is not ulong available || available > usable)
            return HostSaturationCoverage.Invalid;
        return at >= requested.StartUtc && at < requested.EndUtc ? memory.Coverage : HostSaturationCoverage.OutsideWindow;
    }

    private static bool ValidPercent(decimal? value) => value is null or >= 0 and <= 100;
    private static bool Observed(HostSaturationCoverage coverage) =>
        coverage is HostSaturationCoverage.Partial or HostSaturationCoverage.Complete;
    private static HostSaturationCoverage MissingCoverage(HostSaturationCoverage coverage, bool supplied) =>
        !supplied && coverage is HostSaturationCoverage.NotSampled or HostSaturationCoverage.AccessDenied or HostSaturationCoverage.Unavailable
            ? coverage : HostSaturationCoverage.Invalid;
}
