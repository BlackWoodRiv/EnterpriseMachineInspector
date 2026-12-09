namespace EMI.Application.Analysis;

public readonly record struct TimedDiagnosticCount(
    DateTimeOffset At, NormalizedDiagnosticSeverity Severity, long Count);

public enum DiagnosticIntervalCoverage { NoEvidence, Partial, Ready, ReadyWithUnmapped }

public sealed record DiagnosticIntervalAssessment(
    DiagnosticSeveritySummary Summary, DiagnosticIntervalCoverage Coverage,
    IReadOnlyList<NormalizedDiagnosticSeverity> MissingSeverities, int UnmappedRows);

public readonly record struct DiagnosticObservationInterval(DateTimeOffset Start, DateTimeOffset End);

public readonly record struct DiagnosticIntervalExtent(
    TimeSpan Requested, TimeSpan Observed, int ObservedSegments, int UnobservedGaps);

/// <summary>Aggregates caller-supplied diagnostic counts within a half-open interval.</summary>
public static class DiagnosticTimeWindow
{
    public const int MaxEntries = DiagnosticSeveritySummary.MaxEntries;

    /// <summary>
    /// Compares absolute UTC instants, includes the start, and excludes the end.
    /// Input limits and nonnegative counts apply to all supplied entries.
    /// </summary>
    public static DiagnosticSeveritySummary Aggregate(
        DateTimeOffset fromInclusive, DateTimeOffset toExclusive, IEnumerable<TimedDiagnosticCount> entries)
        => AggregateCore(fromInclusive, toExclusive, entries, null);

    /// <summary>
    /// Checks whether supplied counters cover each explicitly requested severity at least once.
    /// An observed zero is a sample; no sample is not a zero. If all requested severities have a
    /// sample but the same interval also contains unmapped counters, readiness remains qualified.
    /// Neither readiness state proves historical log coverage across the interval.
    /// </summary>
    public static DiagnosticIntervalAssessment Assess(
        DateTimeOffset fromInclusive, DateTimeOffset toExclusive,
        IReadOnlyCollection<NormalizedDiagnosticSeverity> required, IEnumerable<TimedDiagnosticCount> entries)
    {
        ArgumentNullException.ThrowIfNull(required);
        int namedSeverities = Enum.GetValues<NormalizedDiagnosticSeverity>().Length - 1;
        if (required.Count < 1 || required.Count > namedSeverities ||
            required.Any(severity => severity == NormalizedDiagnosticSeverity.Unknown || !Enum.IsDefined(severity)) ||
            required.Distinct().Count() != required.Count)
            throw new ArgumentException("Supply distinct named diagnostic severities.", nameof(required));

        var observed = new HashSet<NormalizedDiagnosticSeverity>();
        int unmapped = 0;
        var summary = AggregateCore(fromInclusive, toExclusive, entries, severity =>
        {
            if (severity == NormalizedDiagnosticSeverity.Unknown || !Enum.IsDefined(severity))
                unmapped++;
            else
                observed.Add(severity);
        });
        var missing = required.Where(severity => !observed.Contains(severity)).Order().ToArray();
        var coverage = missing.Length == 0
            ? unmapped == 0 ? DiagnosticIntervalCoverage.Ready : DiagnosticIntervalCoverage.ReadyWithUnmapped
            : observed.Count == 0 && unmapped == 0 ? DiagnosticIntervalCoverage.NoEvidence
            : DiagnosticIntervalCoverage.Partial;
        return new(summary, coverage, Array.AsReadOnly(missing), unmapped);
    }

    /// <summary>
    /// Clips, merges and counts caller-supplied observed intervals. Gaps are unsupplied
    /// evidence, not proof of missing events, data loss, or unavailable history.
    /// </summary>
    public static DiagnosticIntervalExtent SummarizeObservedIntervals(DateTimeOffset fromInclusive,
        DateTimeOffset toExclusive, IReadOnlyList<DiagnosticObservationInterval> observed)
    {
        ArgumentNullException.ThrowIfNull(observed);
        long from = fromInclusive.UtcTicks, to = toExclusive.UtcTicks;
        if (from >= to)
            throw new ArgumentException("The diagnostic time window must have a positive duration.", nameof(toExclusive));
        if (observed.Count > MaxEntries)
            throw new ArgumentException("Observed diagnostic interval limit exceeded.", nameof(observed));

        var spans = new List<(long Start, long End)>();
        foreach (var interval in observed)
        {
            long start = interval.Start.UtcTicks, end = interval.End.UtcTicks;
            if (start >= end)
                throw new ArgumentException("Observed intervals must have positive duration.", nameof(observed));
            if (start < to && end > from)
                spans.Add((Math.Max(start, from), Math.Min(end, to)));
        }
        if (spans.Count == 0)
            return new(TimeSpan.FromTicks(to - from), TimeSpan.Zero, 0, 1);

        spans.Sort((left, right) => left.Start.CompareTo(right.Start));
        var active = spans[0];
        int segments = 1, gaps = active.Start > from ? 1 : 0;
        long observedTicks = 0;
        foreach (var span in spans.Skip(1))
        {
            if (span.Start <= active.End)
            {
                active.End = Math.Max(active.End, span.End);
                continue;
            }
            observedTicks += active.End - active.Start;
            active = span;
            segments++;
            gaps++;
        }
        observedTicks += active.End - active.Start;
        if (active.End < to) gaps++;
        return new(TimeSpan.FromTicks(to - from), TimeSpan.FromTicks(observedTicks), segments, gaps);
    }

    private static DiagnosticSeveritySummary AggregateCore(
        DateTimeOffset fromInclusive, DateTimeOffset toExclusive,
        IEnumerable<TimedDiagnosticCount> entries, Action<NormalizedDiagnosticSeverity>? sample)
    {
        ArgumentNullException.ThrowIfNull(entries);
        long from = fromInclusive.UtcTicks;
        long to = toExclusive.UtcTicks;
        if (from >= to)
            throw new ArgumentException("The diagnostic time window must have a positive duration.", nameof(toExclusive));
        return DiagnosticSeveritySummary.Aggregate(Select());

        IEnumerable<DiagnosticSeverityCount> Select()
        {
            int seen = 0;
            foreach (var entry in entries)
            {
                if (++seen > MaxEntries)
                    throw new ArgumentException("Timed diagnostic entry limit exceeded.", nameof(entries));
                if (entry.Count < 0)
                    throw new ArgumentOutOfRangeException(nameof(entries), "Diagnostic counts cannot be negative.");
                long at = entry.At.UtcTicks;
                if (at >= from && at < to)
                {
                    sample?.Invoke(entry.Severity);
                    yield return new(entry.Severity, entry.Count);
                }
            }
        }
    }
}
