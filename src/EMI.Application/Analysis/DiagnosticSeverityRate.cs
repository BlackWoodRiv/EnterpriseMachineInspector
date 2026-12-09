namespace EMI.Application.Analysis;

public readonly record struct DiagnosticRateSample(TimeSpan Duration, long? TotalCount, decimal? TotalPerSecond);

public readonly record struct DiagnosticSeverityRateDelta(
    NormalizedDiagnosticSeverity Severity, decimal? BaselinePerSecond, decimal? CurrentPerSecond,
    decimal? DeltaPerSecond);

public sealed record DiagnosticSeverityRateResult(
    DiagnosticTrendEvidence Evidence, DiagnosticRateSample Baseline, DiagnosticRateSample Current,
    decimal? TotalDeltaPerSecond, IReadOnlyList<DiagnosticSeverityRateDelta> Rates);

public static class DiagnosticSeverityRate
{
    /// <summary>
    /// Normalizes observed counts by each supplied window's elapsed UTC duration.
    /// These are counts per sample second, not estimated counts beyond the sample. Missing
    /// observations stay unknown; comparable windows must be selected by the caller.
    /// </summary>
    /// <exception cref="ArgumentException">The windows are empty, reversed, overlapping or out of order.</exception>
    public static DiagnosticSeverityRateResult Compare(
        DiagnosticTrendWindow baseline, DiagnosticTrendWindow current, IEnumerable<TimedDiagnosticCount> entries)
    {
        var trend = DiagnosticSeverityTrend.Compare(baseline, current, entries);
        TimeSpan baselineDuration = baseline.ToExclusive - baseline.FromInclusive;
        TimeSpan currentDuration = current.ToExclusive - current.FromInclusive;
        decimal? baselineRate = PerSecond(trend.BaselineTotal, baselineDuration);
        decimal? currentRate = PerSecond(trend.CurrentTotal, currentDuration);

        var rates = trend.Counts.Select(count =>
        {
            decimal? before = PerSecond(count.BaselineCount, baselineDuration);
            decimal? after = PerSecond(count.CurrentCount, currentDuration);
            return new DiagnosticSeverityRateDelta(count.Severity, before, after, after - before);
        }).ToArray();

        return new(trend.Evidence, new(baselineDuration, trend.BaselineTotal, baselineRate),
            new(currentDuration, trend.CurrentTotal, currentRate), currentRate - baselineRate,
            Array.AsReadOnly(rates));
    }

    private static decimal? PerSecond(long? count, TimeSpan duration) =>
        count is long observed ? observed * (decimal)TimeSpan.TicksPerSecond / duration.Ticks : null;
}
