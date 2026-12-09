using EMI.Application.Analysis;

internal static class DiagnosticTimeWindowTests
{
    internal static void Run(Action<bool, string> check)
    {
        var from = new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero);
        var to = from.AddHours(1);
        var summary = DiagnosticTimeWindow.Aggregate(from.ToOffset(TimeSpan.FromHours(2)), to,
        [
            new(from.AddTicks(-1), NormalizedDiagnosticSeverity.Warning, 100),
            new(from.ToOffset(TimeSpan.FromHours(-5)), NormalizedDiagnosticSeverity.Warning, 2),
            new(to.AddTicks(-1).ToOffset(TimeSpan.FromHours(4)), (NormalizedDiagnosticSeverity)99, 3),
            new(to.ToOffset(TimeSpan.FromHours(3)), NormalizedDiagnosticSeverity.Error, 100)
        ]);

        check(summary.Total == 5, "Timed diagnostics use a half-open window across offsets");
        check(summary.Counts.Single(c => c.Severity == NormalizedDiagnosticSeverity.Warning).Count == 2,
            "An entry at the start instant is included regardless of offset");
        check(summary.Counts.Single(c => c.Severity == NormalizedDiagnosticSeverity.Unknown).Count == 3,
            "The last tick is included and an unmapped severity remains unknown");
        check(summary.Counts.Single(c => c.Severity == NormalizedDiagnosticSeverity.Error).Count == 0,
            "An entry at the end instant is excluded regardless of offset");
        check(DiagnosticTimeWindow.Aggregate(from, to, []).Total == 0, "Empty diagnostics produce zero counts");
        check(Throws<ArgumentException>(() => DiagnosticTimeWindow.Aggregate(from, from.ToOffset(TimeSpan.FromHours(2)), [])) &&
            Throws<ArgumentException>(() => DiagnosticTimeWindow.Aggregate(to, from, [])),
            "Same-instant and reversed windows are rejected");
        check(Throws<ArgumentOutOfRangeException>(() => DiagnosticTimeWindow.Aggregate(from, to,
            [new(to, NormalizedDiagnosticSeverity.Debug, -1)])), "Negative counts outside the window are rejected");
        check(Throws<ArgumentException>(() => DiagnosticTimeWindow.Aggregate(from, to, Enumerable.Repeat(
            new TimedDiagnosticCount(to, NormalizedDiagnosticSeverity.Debug, 0), DiagnosticTimeWindow.MaxEntries + 1))),
            "Entry budget also includes out-of-window entries");
        check(Throws<OverflowException>(() => DiagnosticTimeWindow.Aggregate(from, to,
            [new(from, NormalizedDiagnosticSeverity.Warning, long.MaxValue), new(from, NormalizedDiagnosticSeverity.Error, 1)])),
            "In-window count overflow is not wrapped");
        const NormalizedDiagnosticSeverity warning = NormalizedDiagnosticSeverity.Warning;
        const NormalizedDiagnosticSeverity error = NormalizedDiagnosticSeverity.Error;
        var incomplete = DiagnosticTimeWindow.Assess(from, to, [error, warning],
            [new(from, warning, 0), new(to, error, 0), new(to.AddTicks(-1), (NormalizedDiagnosticSeverity)99, 2)]);
        check(incomplete is { Coverage: DiagnosticIntervalCoverage.Partial, UnmappedRows: 1 } &&
            incomplete.MissingSeverities.SequenceEqual([error]) && incomplete.Summary.Total == 2,
            "Explicit zero is covered, exclusive-end samples are not, and unmapped rows do not stand in for a severity");
        check(DiagnosticTimeWindow.Assess(from, to, [warning], [new(from, warning, 0)]).Coverage ==
                DiagnosticIntervalCoverage.Ready &&
            DiagnosticTimeWindow.Assess(from, to, [warning], []).Coverage == DiagnosticIntervalCoverage.NoEvidence,
            "Ready all-zero counters are distinct from an absence of evidence");

        var qualified = DiagnosticTimeWindow.Assess(from, to, [warning, error],
            [new(from, warning, 0), new(from, error, 0), new(from, (NormalizedDiagnosticSeverity)99, 2)]);
        check(qualified is { Coverage: DiagnosticIntervalCoverage.ReadyWithUnmapped,
                MissingSeverities.Count: 0, UnmappedRows: 1 } && qualified.Summary.Total == 2,
            "Requested coverage can be present without silently treating unmapped rows as fully classified");
        check(DiagnosticTimeWindow.Assess(from, to, [warning], [new(from, warning, 0),
                new(to, NormalizedDiagnosticSeverity.Unknown, 2)]).Coverage == DiagnosticIntervalCoverage.Ready &&
            DiagnosticTimeWindow.Assess(from, to, [warning],
                [new(from, NormalizedDiagnosticSeverity.Unknown, 0)]).Coverage == DiagnosticIntervalCoverage.Partial,
            "Out-of-window unknowns don't qualify readiness and unmapped rows alone never satisfy named coverage");
        check(Throws<ArgumentException>(() => DiagnosticTimeWindow.Assess(from, to, [warning, warning], [])) &&
            Throws<ArgumentException>(() => DiagnosticTimeWindow.Assess(from, to, [NormalizedDiagnosticSeverity.Unknown], [])),
            "A caller must specify unique named severity requirements");

        var extent = DiagnosticTimeWindow.SummarizeObservedIntervals(from, to, [
            new(from.AddMinutes(40), to.AddMinutes(2)),
            new(from.AddMinutes(10), from.AddMinutes(20)),
            new(from.AddMinutes(-5), from.AddMinutes(10).ToOffset(TimeSpan.FromHours(2))),
            new(from.AddMinutes(42), from.AddMinutes(45)),
            new(to, to.AddHours(1))
        ]);
        check(extent == new DiagnosticIntervalExtent(TimeSpan.FromHours(1), TimeSpan.FromMinutes(40), 2, 1),
            "Observed intervals are clipped, coalesced and counted once across offsets and overlaps");
        check(DiagnosticTimeWindow.SummarizeObservedIntervals(from, to, []) is { ObservedSegments: 0, UnobservedGaps: 1 } &&
            DiagnosticTimeWindow.SummarizeObservedIntervals(from, to, [new(from, to)]) is
                { ObservedSegments: 1, UnobservedGaps: 0 },
            "No supplied observation does not become a complete observation window");
        check(Throws<ArgumentException>(() => DiagnosticTimeWindow.SummarizeObservedIntervals(from, to,
                [new(from.AddDays(1), from.AddDays(1))])) &&
            Throws<ArgumentException>(() => DiagnosticTimeWindow.SummarizeObservedIntervals(from, to,
                Enumerable.Repeat(new DiagnosticObservationInterval(from, to), DiagnosticTimeWindow.MaxEntries + 1).ToArray())),
            "Invalid intervals outside the requested window and oversized input are rejected");


    }

    private static bool Throws<T>(Action action) where T : Exception
    {
        try { action(); return false; }
        catch (T) { return true; }
    }
}
