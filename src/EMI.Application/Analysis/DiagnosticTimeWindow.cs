namespace EMI.Application.Analysis;

public readonly record struct TimedDiagnosticCount(
    DateTimeOffset At, NormalizedDiagnosticSeverity Severity, long Count);

public enum DiagnosticIntervalCoverage { NoEvidence, Partial, Ready, ReadyWithUnmapped }

public sealed record DiagnosticIntervalAssessment(
    DiagnosticSeveritySummary Summary, DiagnosticIntervalCoverage Coverage,
    IReadOnlyList<NormalizedDiagnosticSeverity> MissingSeverities, int UnmappedRows);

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
