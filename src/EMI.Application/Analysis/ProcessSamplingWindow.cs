namespace EMI.Application.Analysis;

/// <summary>Normalized identity and cumulative-counter evidence for a sampled process.</summary>
public readonly record struct TimedProcessObservation(int ProcessId, Guid? InstanceKey, long? CumulativeProcessorTicks);

/// <summary>TimeSpan ticks on one caller-supplied monotonic time base, not wall-clock timestamps.</summary>
public sealed record MonotonicProcessSnapshot(
    long SampleTicks, bool CoverageComplete, IReadOnlyList<TimedProcessObservation> Observations);

public readonly record struct ProcessSamplingWindowCounts(
    int ComparableCounters, int UncomparableCounters, int ReusedIdentifiers, int UnknownIdentity,
    int ObservedOnlyAtStart, int ObservedOnlyAtEnd, int OtherSampleIncomplete,
    bool InvalidEvidence = false, bool LimitExceeded = false);

public static class ProcessSamplingWindow
{
    public const int MaximumObservationsPerSnapshot = 4096;
    public const long MaximumWindowTicks = 10 * TimeSpan.TicksPerMinute;

    /// <summary>
    /// Compares caller-supplied monotonic samples. One visible PID can denote two instances.
    /// A process that starts and exits entirely between the samples cannot be inferred. No CPU
    /// rate, process identity or affinity is returned.
    /// </summary>
    public static ProcessSamplingWindowCounts Compare(MonotonicProcessSnapshot start, MonotonicProcessSnapshot end)
    {
        ArgumentNullException.ThrowIfNull(start);
        ArgumentNullException.ThrowIfNull(end);
        ArgumentNullException.ThrowIfNull(start.Observations);
        ArgumentNullException.ThrowIfNull(end.Observations);
        if (start.Observations.Count > MaximumObservationsPerSnapshot ||
            end.Observations.Count > MaximumObservationsPerSnapshot)
            return default(ProcessSamplingWindowCounts) with { LimitExceeded = true };
        if (start.SampleTicks < 0 || end.SampleTicks <= start.SampleTicks)
            return default(ProcessSamplingWindowCounts) with { InvalidEvidence = true };
        if (end.SampleTicks - start.SampleTicks > MaximumWindowTicks)
            return default(ProcessSamplingWindowCounts) with { LimitExceeded = true };

        var before = Index(start.Observations);
        var after = Index(end.Observations);
        if (before is null || after is null)
            return default(ProcessSamplingWindowCounts) with { InvalidEvidence = true };

        int comparable = 0, uncomparable = 0, reused = 0, unknown = 0, startOnly = 0, endOnly = 0, partial = 0;
        foreach (var (pid, first) in before)
        {
            if (!after.TryGetValue(pid, out var second))
            {
                if (end.CoverageComplete) startOnly++;
                else partial++;
            }
            else if (!first.InstanceKey.HasValue || !second.InstanceKey.HasValue)
                unknown++;
            else if (first.InstanceKey != second.InstanceKey)
                reused++;
            else if (first.CumulativeProcessorTicks is long left && second.CumulativeProcessorTicks is long right && right >= left)
                comparable++;
            else
                uncomparable++;
        }
        foreach (int pid in after.Keys)
        {
            if (before.ContainsKey(pid))
                continue;
            if (start.CoverageComplete) endOnly++;
            else partial++;
        }

        return new(comparable, uncomparable, reused, unknown, startOnly, endOnly, partial);
    }

    private static Dictionary<int, TimedProcessObservation>? Index(IReadOnlyList<TimedProcessObservation> rows)
    {
        var index = new Dictionary<int, TimedProcessObservation>();
        foreach (var row in rows)
            if (row.ProcessId <= 0 || row.InstanceKey == Guid.Empty || row.CumulativeProcessorTicks is < 0 ||
                !index.TryAdd(row.ProcessId, row))
                return null;
        return index;
    }
}
