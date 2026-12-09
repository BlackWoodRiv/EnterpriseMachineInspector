namespace EMI.Application.Analysis;

public readonly record struct TimedDiagnosticCount(
    DateTimeOffset At, NormalizedDiagnosticSeverity Severity, long Count);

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
                    yield return new(entry.Severity, entry.Count);
            }
        }
    }
}
