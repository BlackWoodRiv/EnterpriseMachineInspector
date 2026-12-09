namespace EMI.Application.Analysis;

public sealed record PerformanceCounterSample(
    Guid CounterSeries, TimeSpan MonotonicCapture,
    ulong? TotalProcessorTicks = null, ulong? IdleProcessorTicks = null,
    ulong? TotalMemoryBytes = null, ulong? AvailableMemoryBytes = null,
    ulong? DiskReadBytes = null, ulong? DiskWrittenBytes = null);

public sealed record PerformanceCounterSummary(
    TimeSpan Elapsed, decimal? CpuBusyPercent, decimal? MemoryUsedPercentAtEnd,
    decimal? DiskReadBytesPerSecond, decimal? DiskWrittenBytesPerSecond);

/// <summary>Derives metrics from bounded snapshots of one unmodified cumulative counter series.</summary>
public static class PerformanceCounterWindow
{
    public static readonly TimeSpan MaxWindow = TimeSpan.FromMinutes(10);

    /// <summary>
    /// Returns null per unavailable or resetting metric. It does not collect samples or classify
    /// the device as saturated; memory-at-end is a point observation, not a sampled average.
    /// </summary>
    public static PerformanceCounterSummary Evaluate(PerformanceCounterSample baseline, PerformanceCounterSample current)
    {
        ArgumentNullException.ThrowIfNull(baseline);
        ArgumentNullException.ThrowIfNull(current);
        if (baseline.CounterSeries == Guid.Empty || baseline.CounterSeries != current.CounterSeries ||
            baseline.MonotonicCapture < TimeSpan.Zero || current.MonotonicCapture <= baseline.MonotonicCapture ||
            current.MonotonicCapture - baseline.MonotonicCapture > MaxWindow)
            throw new ArgumentException("Expected a bounded increasing window in one counter series.", nameof(current));

        var elapsed = current.MonotonicCapture - baseline.MonotonicCapture;
        decimal seconds = (decimal)elapsed.Ticks / TimeSpan.TicksPerSecond;
        ulong? processorDelta = Delta(baseline.TotalProcessorTicks, current.TotalProcessorTicks);
        ulong? idleDelta = Delta(baseline.IdleProcessorTicks, current.IdleProcessorTicks);
        decimal? cpu = baseline.IdleProcessorTicks <= baseline.TotalProcessorTicks &&
            current.IdleProcessorTicks <= current.TotalProcessorTicks &&
            processorDelta is { } total && total > 0 && idleDelta is { } idle && idle <= total
            ? 100m * (total - idle) / total : null;
        decimal? memory = current.TotalMemoryBytes is { } capacity && capacity > 0 &&
            current.AvailableMemoryBytes is { } available && available <= capacity
            ? 100m * (capacity - available) / capacity : null;
        decimal? reads = Delta(baseline.DiskReadBytes, current.DiskReadBytes) is { } bytesRead
            ? bytesRead / seconds : null;
        decimal? writes = Delta(baseline.DiskWrittenBytes, current.DiskWrittenBytes) is { } bytesWritten
            ? bytesWritten / seconds : null;
        return new(elapsed, cpu, memory, reads, writes);
    }

    private static ulong? Delta(ulong? baseline, ulong? current) =>
        baseline is { } prior && current is { } next && next >= prior ? next - prior : null;
}
