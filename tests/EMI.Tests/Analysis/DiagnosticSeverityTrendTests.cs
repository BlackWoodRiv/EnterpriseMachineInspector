using EMI.Application.Analysis;

internal static class DiagnosticSeverityTrendTests
{
    public static void Run(Action<bool, string> check)
    {
        var t = new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero);
        var baseline = new DiagnosticTrendWindow(t, t.AddHours(1));
        var current = new DiagnosticTrendWindow(t.AddHours(1), t.AddHours(2));
        var warning = NormalizedDiagnosticSeverity.Warning;
        var error = NormalizedDiagnosticSeverity.Error;

        DiagnosticSeverityTrendResult Compare(params TimedDiagnosticCount[] rows) =>
            DiagnosticSeverityTrend.Compare(baseline, current, rows);
        static DiagnosticSeverityDelta For(DiagnosticSeverityTrendResult result, NormalizedDiagnosticSeverity level) =>
            result.Counts.Single(row => row.Severity == level);

        var output = Compare(
            new(t.AddTicks(-1), warning, 99),
            new(t.ToOffset(TimeSpan.FromHours(-3)), warning, 2),
            new(t.AddMinutes(2), warning, 1),
            new(t.AddMinutes(3), error, 0),
            new(t.AddHours(1).ToOffset(TimeSpan.FromHours(2)), warning, 7),
            new(t.AddHours(2).AddTicks(-1), (NormalizedDiagnosticSeverity)99, 1),
            new(t.AddHours(2), warning, 99));
        check(output is { Evidence: DiagnosticTrendEvidence.Compared, BaselineTotal: 3, CurrentTotal: 8 }
            && For(output, warning) == new DiagnosticSeverityDelta(warning, 3, 7, 4),
            "Trend windows share a boundary but never double-count it; offsets compare as UTC instants");
        check(For(output, error) == new DiagnosticSeverityDelta(error, 0, null, null)
            && For(output, NormalizedDiagnosticSeverity.Unknown) ==
                new DiagnosticSeverityDelta(NormalizedDiagnosticSeverity.Unknown, null, 1, null),
            "A missing severity is not zero, and unrecognized severities retain Unknown evidence");
        check(output.Counts.Select(row => row.Severity).SequenceEqual(Enum.GetValues<NormalizedDiagnosticSeverity>()),
            "Normalized severity output has deterministic order");
        check(Compare(new TimedDiagnosticCount(t, warning, 0)) is
            { Evidence: DiagnosticTrendEvidence.MissingEvidence, BaselineTotal: 0, CurrentTotal: null },
            "An absent window is distinct from an explicitly observed zero");
        check(Compare() is { Evidence: DiagnosticTrendEvidence.MissingEvidence, BaselineTotal: null, CurrentTotal: null },
            "Two empty windows record missing evidence rather than a flat trend");
        var gap = DiagnosticSeverityTrend.Compare(baseline, new(t.AddHours(3), t.AddHours(5)),
            [new(t.AddHours(2), error, 9), new(t.AddHours(3), warning, 1), new(t, warning, 2)]);
        check(gap is { BaselineTotal: 2, CurrentTotal: 1 } && For(gap, warning).Delta == -1,
            "Unequal raw count windows can be compared without including the gap or claiming a rate");
        check(Throws(() => DiagnosticSeverityTrend.Compare(current, baseline, []))
            && Throws(() => DiagnosticSeverityTrend.Compare(baseline, new(t.AddMinutes(30), t.AddHours(2)), []))
            && Throws(() => DiagnosticSeverityTrend.Compare(new(t, t), current, [])),
            "Out-of-order, overlapping, and empty windows are rejected");
        check(Compare(new(t, warning, 3), new(t.AddDays(1), error, -1)) is
            { Evidence: DiagnosticTrendEvidence.InvalidEvidence, BaselineTotal: null, CurrentTotal: null, Counts.Count: 0 },
            "Invalid evidence anywhere discards prior observations rather than returning a partial trend");
        check(DiagnosticSeverityTrend.Compare(baseline, current, Enumerable.Repeat(
                new TimedDiagnosticCount(t.AddDays(1), warning, 1), DiagnosticTimeWindow.MaxEntries + 1)).Evidence
            == DiagnosticTrendEvidence.InvalidEvidence, "All entries count against the shared bound");
        check(Compare(new(t, warning, long.MaxValue), new(t, error, 1)).Evidence ==
            DiagnosticTrendEvidence.InvalidEvidence, "Overflow discards the trend rather than wrapping counts");
        check(For(Compare(new(t, warning, long.MaxValue), new(t.AddHours(1), warning, 0)), warning).Delta ==
            -long.MaxValue, "Extreme valid delta is representable without an overflow");
    }

    private static bool Throws(Action action)
    {
        try { action(); return false; }
        catch (ArgumentException) { return true; }
    }
}
