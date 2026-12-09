namespace EMI.Application.Analysis;

/// <summary>Read, write and other process I/O counters across all I/O devices and sources.</summary>
public readonly record struct ProcessIoCounters(
    ulong? ReadOperations, ulong? WriteOperations, ulong? OtherOperations,
    ulong? ReadBytes, ulong? WrittenBytes, ulong? OtherBytes);

/// <summary>Cumulative counters captured on the same monotonic time base as the sampling window.</summary>
public readonly record struct ProcessCounterSample(
    long SampleTicks, TimedProcessObservation Process, ProcessIoCounters CumulativeIo);

public readonly record struct ProcessCounterDelta(
    TimeSpan Elapsed, TimeSpan? ProcessorTimeDelta, decimal? MachineCpuPercent,
    ProcessIoCounters IoDelta)
{
    /// <summary>
    /// Calculates one window for an unchanged process instance. I/O deltas are counts and bytes
    /// over that window. Missing or decreasing counters have no delta.
    /// </summary>
    public static ProcessCounterDelta? Calculate(ProcessCounterSample start, ProcessCounterSample end,
        int? logicalProcessorCount)
    {
        if (start.Process.ProcessId <= 0 || start.Process.ProcessId != end.Process.ProcessId ||
            start.Process.InstanceKey is not Guid instance || instance == Guid.Empty ||
            instance != end.Process.InstanceKey ||
            start.SampleTicks < 0 || end.SampleTicks <= start.SampleTicks)
            return null;

        long elapsedTicks = end.SampleTicks - start.SampleTicks;
        if (elapsedTicks > ProcessSamplingWindow.MaximumWindowTicks)
            return null;

        long? cpuTicks = start.Process.CumulativeProcessorTicks is >= 0 and long prior &&
            end.Process.CumulativeProcessorTicks is long current && current >= prior
            ? current - prior : null;
        decimal? cpuPercent = null;
        if (cpuTicks is long cpu && logicalProcessorCount is > 0 and int processors)
        {
            decimal capacityTicks = (decimal)elapsedTicks * processors;
            if (cpu <= capacityTicks)
                cpuPercent = 100m * cpu / capacityTicks;
        }
        TimeSpan? processorTime = cpuTicks is long delta ? TimeSpan.FromTicks(delta) : null;

        var first = start.CumulativeIo;
        var last = end.CumulativeIo;
        return new(TimeSpan.FromTicks(elapsedTicks), processorTime, cpuPercent, new(
            Difference(first.ReadOperations, last.ReadOperations),
            Difference(first.WriteOperations, last.WriteOperations),
            Difference(first.OtherOperations, last.OtherOperations),
            Difference(first.ReadBytes, last.ReadBytes),
            Difference(first.WrittenBytes, last.WrittenBytes),
            Difference(first.OtherBytes, last.OtherBytes)));
    }

    private static ulong? Difference(ulong? start, ulong? end) =>
        start is ulong prior && end is ulong current && current >= prior ? current - prior : null;
}
