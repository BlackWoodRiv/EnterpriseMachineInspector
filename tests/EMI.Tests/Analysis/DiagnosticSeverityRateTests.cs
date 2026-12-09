using EMI.Application.Analysis;

internal static class DiagnosticSeverityRateTests
{
    public static void Run(Action<bool, string> check)
    {
        var t = new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero);
        const NormalizedDiagnosticSeverity warning = NormalizedDiagnosticSeverity.Warning;
        const NormalizedDiagnosticSeverity error = NormalizedDiagnosticSeverity.Error;
        var baseline = new DiagnosticTrendWindow(t.ToOffset(TimeSpan.FromHours(-3)), t.AddSeconds(2));
        var current = new DiagnosticTrendWindow(t.AddSeconds(2), t.AddSeconds(6).ToOffset(TimeSpan.FromHours(2)));

        DiagnosticSeverityRateResult Compare(params TimedDiagnosticCount[] rows) =>
            DiagnosticSeverityRate.Compare(baseline, current, rows);
        static DiagnosticSeverityRateDelta For(DiagnosticSeverityRateResult result, NormalizedDiagnosticSeverity level) =>
            result.Rates.Single(rate => rate.Severity == level);

        var sameRate = Compare(new(t, warning, 2), new(t.AddSeconds(2), warning, 4));
        check(sameRate.Evidence == DiagnosticTrendEvidence.Compared &&
                sameRate.Baseline == new DiagnosticRateSample(TimeSpan.FromSeconds(2), 2, 1m) &&
                sameRate.Current == new DiagnosticRateSample(TimeSpan.FromSeconds(4), 4, 1m) &&
                sameRate.TotalDeltaPerSecond == 0m,
            "Unequal count windows can have equal per-second rates; durations use UTC elapsed time");
        check(For(Compare(new(t, warning, 3), new(t.AddSeconds(2), warning, 2)), warning)
                == new DiagnosticSeverityRateDelta(warning, 1.5m, 0.5m, -1m),
            "Rates preserve fractional counts per second and direction of change");
        var absentSeverity = Compare(new(t, warning, 0), new(t.AddSeconds(2), error, 0));
        check(For(absentSeverity, warning) == new DiagnosticSeverityRateDelta(warning, 0m, null, null)
            && For(absentSeverity, error) == new DiagnosticSeverityRateDelta(error, null, 0m, null),
            "A real zero counter is a zero rate, while a missing severity stays unknown");
        check(Compare(new TimedDiagnosticCount(t, warning, 4)) is
            { Evidence: DiagnosticTrendEvidence.MissingEvidence, Baseline.TotalPerSecond: 2m,
                Current.TotalCount: null, Current.TotalPerSecond: null, TotalDeltaPerSecond: null },
            "An absent whole window preserves its duration but cannot be treated as a zero rate");
        check(Compare(new(t.AddTicks(-1), warning, 99), new(t.AddSeconds(2), warning, 4),
            new(t.AddSeconds(6), warning, 99)) is
            { Baseline.TotalPerSecond: null, Current.TotalPerSecond: 1m },
            "Half-open windows exclude entries before the baseline or at the current end");
        var narrow = DiagnosticSeverityRate.Compare(new(t, t.AddTicks(1)),
            new(t.AddTicks(1), t.AddTicks(2)), [new(t, warning, long.MaxValue), new(t.AddTicks(1), warning, 0)]);
        check(narrow.Baseline.TotalPerSecond == long.MaxValue * 10_000_000m
            && narrow.TotalDeltaPerSecond == -(long.MaxValue * 10_000_000m),
            "Very short valid windows and maximum valid counts remain representable");
        check(Compare(new(t, warning, 1), new(t.AddDays(1), warning, -1)) is
            { Evidence: DiagnosticTrendEvidence.InvalidEvidence, Rates.Count: 0,
                Baseline.TotalPerSecond: null, Current.TotalPerSecond: null },
            "Invalid evidence discards all rates, even if valid input appeared first");
        check(DiagnosticSeverityRate.Compare(baseline, current, Enumerable.Repeat(
                new TimedDiagnosticCount(t.AddDays(1), warning, 1), DiagnosticTimeWindow.MaxEntries + 1)).Evidence
            == DiagnosticTrendEvidence.InvalidEvidence, "The rate comparison inherits the normalized entry bound");
        check(Throws(() => DiagnosticSeverityRate.Compare(current, baseline, []))
            && Throws(() => DiagnosticSeverityRate.Compare(baseline, new(t.AddSeconds(1), t.AddSeconds(5)), [])),
            "Out-of-order and overlapping windows are rejected before rate calculation");
    }

    private static bool Throws(Action action)
    {
        try { action(); return false; }
        catch (ArgumentException) { return true; }
    }
}
