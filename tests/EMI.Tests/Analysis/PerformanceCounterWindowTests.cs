using EMI.Application.Analysis;

internal static class PerformanceCounterWindowTests
{
    internal static void Run(Action<bool, string> check)
    {
        var series = Guid.Parse("247a0feb-42f3-4848-bccf-92397390d34b");
        var first = new PerformanceCounterSample(series, TimeSpan.Zero, 1000, 400, 100, 25, 100, 600);
        var second = first with { MonotonicCapture = TimeSpan.FromMilliseconds(500), TotalProcessorTicks = 1200,
            IdleProcessorTicks = 450, AvailableMemoryBytes = 40, DiskReadBytes = 1100, DiskWrittenBytes = 600 };
        check(PerformanceCounterWindow.Evaluate(first, second) == new PerformanceCounterSummary(
            TimeSpan.FromMilliseconds(500), 75m, 60m, 2000m, 0m),
            "Counter deltas use a monotonic subsecond interval and retain an explicitly measured zero rate");
        var invalid = second with { IdleProcessorTicks = 700, AvailableMemoryBytes = 101,
            DiskReadBytes = 50, DiskWrittenBytes = 900 };
        check(PerformanceCounterWindow.Evaluate(first, invalid) is
            { CpuBusyPercent: null, MemoryUsedPercentAtEnd: null, DiskReadBytesPerSecond: null,
                DiskWrittenBytesPerSecond: 600m },
            "Impossible CPU and memory values and a reset disk counter do not hide an independent valid rate");
        var idle = second with { IdleProcessorTicks = 600, AvailableMemoryBytes = 100, DiskWrittenBytes = null };
        check(PerformanceCounterWindow.Evaluate(first, idle) is
            { CpuBusyPercent: 0m, MemoryUsedPercentAtEnd: 0m, DiskWrittenBytesPerSecond: null },
            "Observed zero CPU and memory stay distinct from a missing metric");
        check(PerformanceCounterWindow.Evaluate(first, second with { TotalProcessorTicks = 1000,
                IdleProcessorTicks = 400 }).CpuBusyPercent is null,
            "An unchanged processor sample counter does not imply a measured idle percentage");
        check(Reject(() => PerformanceCounterWindow.Evaluate(first, first)) &&
            Reject(() => PerformanceCounterWindow.Evaluate(first, second with { CounterSeries = Guid.Empty })) &&
            Reject(() => PerformanceCounterWindow.Evaluate(first, second with {
                MonotonicCapture = PerformanceCounterWindow.MaxWindow.Add(TimeSpan.FromTicks(1)) })),
            "Equal timestamps, mismatched series, and oversized intervals are rejected");
    }

    private static bool Reject(Action operation)
    {
        try { operation(); }
        catch (ArgumentException) { return true; }
        return false;
    }
}
