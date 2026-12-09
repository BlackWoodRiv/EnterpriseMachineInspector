namespace EMI.Application.Analysis;

public readonly record struct DiagnosticTrendWindow(DateTimeOffset FromInclusive, DateTimeOffset ToExclusive);

public enum DiagnosticTrendEvidence { MissingEvidence, Compared, InvalidEvidence }

public readonly record struct DiagnosticSeverityDelta(
    NormalizedDiagnosticSeverity Severity, long? BaselineCount, long? CurrentCount, long? Delta);

public sealed record DiagnosticSeverityTrendResult(
    DiagnosticTrendEvidence Evidence, long? BaselineTotal, long? CurrentTotal,
    IReadOnlyList<DiagnosticSeverityDelta> Counts);

public static class DiagnosticSeverityTrend
{
    /// <summary>
    /// Compares counts in two ordered, non-overlapping half-open UTC windows. Deltas are absolute
    /// counts, not rates. Missing rows do not imply observed zero or complete coverage.
    /// </summary>
    /// <exception cref="ArgumentException">Either window is empty, reversed, or out of order.</exception>
    public static DiagnosticSeverityTrendResult Compare(
        DiagnosticTrendWindow baseline, DiagnosticTrendWindow current, IEnumerable<TimedDiagnosticCount> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);
        long fromBaseline = baseline.FromInclusive.UtcTicks, toBaseline = baseline.ToExclusive.UtcTicks;
        long fromCurrent = current.FromInclusive.UtcTicks, toCurrent = current.ToExclusive.UtcTicks;
        if (fromBaseline >= toBaseline || fromCurrent >= toCurrent || toBaseline > fromCurrent)
            throw new ArgumentException("Expected two positive, ordered and non-overlapping diagnostic windows.");

        var baselineEntries = new List<DiagnosticSeverityCount>();
        var currentEntries = new List<DiagnosticSeverityCount>();
        var baselineSeverities = new HashSet<NormalizedDiagnosticSeverity>();
        var currentSeverities = new HashSet<NormalizedDiagnosticSeverity>();
        int seen = 0;
        foreach (var entry in entries)
        {
            if (++seen > DiagnosticTimeWindow.MaxEntries || entry.Count < 0)
                return InvalidEvidence();
            long at = entry.At.UtcTicks;
            var severity = Enum.IsDefined(entry.Severity) ? entry.Severity : NormalizedDiagnosticSeverity.Unknown;
            if (at >= fromBaseline && at < toBaseline)
            {
                baselineEntries.Add(new(severity, entry.Count));
                baselineSeverities.Add(severity);
            }
            else if (at >= fromCurrent && at < toCurrent)
            {
                currentEntries.Add(new(severity, entry.Count));
                currentSeverities.Add(severity);
            }
        }

        DiagnosticSeveritySummary oldSummary, newSummary;
        try
        {
            oldSummary = DiagnosticSeveritySummary.Aggregate(baselineEntries);
            newSummary = DiagnosticSeveritySummary.Aggregate(currentEntries);
        }
        catch (OverflowException)
        {
            return InvalidEvidence();
        }

        var counts = oldSummary.Counts.Zip(newSummary.Counts, (oldCount, newCount) =>
        {
            var severity = oldCount.Severity;
            long? before = baselineSeverities.Contains(severity) ? oldCount.Count : null;
            long? after = currentSeverities.Contains(severity) ? newCount.Count : null;
            return new DiagnosticSeverityDelta(severity, before, after, after - before);
        }).ToArray();
        long? baselineTotal = baselineEntries.Count == 0 ? null : oldSummary.Total;
        long? currentTotal = currentEntries.Count == 0 ? null : newSummary.Total;
        var evidence = baselineTotal.HasValue && currentTotal.HasValue
            ? DiagnosticTrendEvidence.Compared : DiagnosticTrendEvidence.MissingEvidence;
        return new(evidence, baselineTotal, currentTotal, Array.AsReadOnly(counts));
    }

    private static DiagnosticSeverityTrendResult InvalidEvidence() =>
        new(DiagnosticTrendEvidence.InvalidEvidence, null, null, []);
}
