using EMI.Application.Analysis;

internal static class DiagnosticSeveritySummaryTests
{
    internal static void Run(Action<bool, string> check)
    {
        var summary = DiagnosticSeveritySummary.Aggregate(
        [
            new(NormalizedDiagnosticSeverity.Warning, 2),
            new(NormalizedDiagnosticSeverity.Error, 3),
            new(NormalizedDiagnosticSeverity.Warning, 4),
            new((NormalizedDiagnosticSeverity)99, 5),
            new(NormalizedDiagnosticSeverity.Unknown, 1)
        ]);
        check(summary.Total == 15, "Diagnostic summary totals normalized counts");
        check(summary.Counts.Single(c => c.Severity == NormalizedDiagnosticSeverity.Warning).Count == 6,
            "Repeated known severities are summed");
        check(summary.Counts.Single(c => c.Severity == NormalizedDiagnosticSeverity.Unknown).Count == 6,
            "Unknown severity preserves explicit and unmapped evidence");
        check(summary.Counts.Select(c => c.Severity).SequenceEqual(Enum.GetValues<NormalizedDiagnosticSeverity>()) &&
            summary.Counts.Single(c => c.Severity == NormalizedDiagnosticSeverity.Trace).Count == 0,
            "Output has deterministic bins including zero counts");
        check(DiagnosticSeveritySummary.Aggregate([]).Total == 0, "Empty diagnostics produce zero counts");
        check(DiagnosticSeveritySummary.Aggregate([new(NormalizedDiagnosticSeverity.Critical, long.MaxValue)])
            .Total == long.MaxValue, "Maximum representable count stays exact");
        check(Throws<ArgumentOutOfRangeException>(() => DiagnosticSeveritySummary.Aggregate(
            [new(NormalizedDiagnosticSeverity.Error, -1)])), "Negative counts are rejected");
        check(Throws<OverflowException>(() => DiagnosticSeveritySummary.Aggregate(
            [new(NormalizedDiagnosticSeverity.Warning, long.MaxValue), new(NormalizedDiagnosticSeverity.Error, 1)])),
            "Total overflow is detected rather than wrapped");
        check(Throws<ArgumentException>(() => DiagnosticSeveritySummary.Aggregate(Enumerable.Repeat(
            new DiagnosticSeverityCount(NormalizedDiagnosticSeverity.Debug, 0), DiagnosticSeveritySummary.MaxEntries + 1))),
            "Diagnostic summary processing is bounded");
    }

    private static bool Throws<T>(Action action) where T : Exception
    {
        try { action(); return false; }
        catch (T) { return true; }
    }
}
