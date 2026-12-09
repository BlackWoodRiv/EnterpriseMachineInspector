using EMI.Reporting;

internal static class SnapshotWindowCoverageTests
{
    internal static void Run(Action<bool, string> check)
    {
        var from = new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero);
        var to = from.AddMinutes(10);
        var review = SnapshotWindowCoverage.Summarize(from.ToOffset(TimeSpan.FromHours(2)), to,
        [
            to.ToOffset(TimeSpan.FromHours(-5)), from.AddTicks(-1), from,
            to.AddTicks(-1).ToOffset(TimeSpan.FromHours(3)), from.ToOffset(TimeSpan.FromHours(4)), to.AddTicks(1)
        ]);
        check(review is { State: SnapshotWindowCoverageState.Ready, Before: 1, Inside: 3, After: 2, Missing: 0 },
            "UTC half-open review counts unordered entries and repeats");
        check(SnapshotWindowCoverage.Summarize(from, to, [from.AddTicks(-1), to]) is
            { State: SnapshotWindowCoverageState.Ready, Inside: 0 },
            "Known outside-window evidence is distinct from no timestamp evidence");
        check(SnapshotWindowCoverage.Summarize(from, to, [null, from, null]) is
            { State: SnapshotWindowCoverageState.Partial, Inside: 1, Missing: 2 },
            "Known and missing timestamps produce partial coverage");
        check(SnapshotWindowCoverage.Summarize(from, to, [null, null]) is
            { State: SnapshotWindowCoverageState.NoEvidence, Missing: 2, Inside: 0 },
            "All missing timestamps leave no comparable evidence");
        check(SnapshotWindowCoverage.Summarize(from, to, []) is
            { State: SnapshotWindowCoverageState.NoEvidence, Missing: 0, Inside: 0 },
            "An empty timestamp sequence has no evidence");
        check(SnapshotWindowCoverage.Summarize(from, to,
            Enumerable.Repeat<DateTimeOffset?>(from, SnapshotWindowCoverage.MaximumEntries)) is
            { State: SnapshotWindowCoverageState.Ready, Inside: SnapshotWindowCoverage.MaximumEntries },
            "The supported entry limit is inclusive");
        check(SnapshotWindowCoverage.Summarize(from, to,
            Enumerable.Repeat<DateTimeOffset?>(null, SnapshotWindowCoverage.MaximumEntries + 1)) is
            { State: SnapshotWindowCoverageState.LimitExceeded, Before: 0, Inside: 0, After: 0, Missing: 0 },
            "Missing values count against the bound and rejected results do not leak partial counts");
        check(Rejected(() => SnapshotWindowCoverage.Summarize(from, from.ToOffset(TimeSpan.FromHours(4)), [])) &&
            Rejected(() => SnapshotWindowCoverage.Summarize(to, from, [])),
            "Same-instant and reversed windows are invalid");

        check(SnapshotWindowCoverage.LongestUncoveredSpan(from, to, []) == to - from,
            "An empty coverage set leaves the whole review window uncovered");
        check(SnapshotWindowCoverage.LongestUncoveredSpan(from, to,
            [(from.AddMinutes(6), from.AddMinutes(8)), (from.AddMinutes(1), from.AddMinutes(2))])
            == TimeSpan.FromMinutes(4),
            "An interior gap can exceed both boundary gaps in unordered coverage");
        check(SnapshotWindowCoverage.LongestUncoveredSpan(from, to,
            [(from.AddMinutes(6), from.AddMinutes(7)), (from.AddMinutes(4), from.AddMinutes(5))])
            == TimeSpan.FromMinutes(4),
            "The leading gap can be longest");
        check(SnapshotWindowCoverage.LongestUncoveredSpan(from, to,
            [(from.AddMinutes(1), from.AddMinutes(3))]) == TimeSpan.FromMinutes(7),
            "The trailing gap can be longest");
        check(SnapshotWindowCoverage.LongestUncoveredSpan(from, to,
        [
            (from.AddMinutes(3).ToOffset(TimeSpan.FromHours(2)), from.AddMinutes(6)),
            (from.AddMinutes(-1), from.AddMinutes(3)),
            (from.AddMinutes(4), from.AddMinutes(5)),
            (from.AddMinutes(5), to.AddMinutes(1))
        ]) == TimeSpan.Zero,
            "Clipped, adjacent, overlapping and nested coverage fully covers the window by UTC instant");
        check(SnapshotWindowCoverage.LongestUncoveredSpan(from, to,
            [(from.AddTicks(-1), from), (to, to.AddTicks(1))]) == to - from,
            "Intervals touching only the review window's boundaries add no coverage");
        check(Rejected(() => SnapshotWindowCoverage.LongestUncoveredSpan(to, from, [])) &&
            Rejected(() => SnapshotWindowCoverage.LongestUncoveredSpan(from, to,
                [(to, to.ToOffset(TimeSpan.FromHours(2)))])),
            "A reversed window and a zero-duration interval are rejected");
        check(SnapshotWindowCoverage.LongestUncoveredSpan(from, to,
            Enumerable.Repeat((from, to), SnapshotWindowCoverage.MaximumEntries)) == TimeSpan.Zero &&
            Rejected(() => SnapshotWindowCoverage.LongestUncoveredSpan(from, to,
                Enumerable.Repeat((to, to.AddTicks(1)), SnapshotWindowCoverage.MaximumEntries + 1))),
            "The inclusive interval limit counts even intervals outside the window");
    }

    private static bool Rejected(Action action)
    {
        try { action(); return false; }
        catch (ArgumentException) { return true; }
    }
}
