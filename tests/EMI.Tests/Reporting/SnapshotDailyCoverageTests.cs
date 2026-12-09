using EMI.Reporting;

internal static class SnapshotDailyCoverageTests
{
    internal static void Run(Action<bool, string> check)
    {
        var day = new DateOnly(2026, 12, 9);
        var from = new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero);
        var to = from.AddDays(3);
        check(SnapshotDailyCoverage.Summarize(day, day.AddDays(3),
            [from.AddTicks(-1), to, from, from.AddHours(18).ToOffset(TimeSpan.FromHours(9)),
             from.AddDays(2).ToOffset(TimeSpan.FromHours(-7))]) is
            { State: SnapshotDailyCoverageState.Ready, ExpectedDayCount: 3, CoveredDayCount: 2, MissingDayCount: 1 },
            "UTC days are deduplicated and both review boundaries are respected");
        check(SnapshotDailyCoverage.Summarize(day, day.AddDays(1), [null, from]) is
            { State: SnapshotDailyCoverageState.Partial, MissingDayCount: 0, MissingEvidenceCount: 1 },
            "Full observed-day coverage with missing timestamps remains partial");
        check(SnapshotDailyCoverage.Summarize(day, day.AddDays(3), [null, null]) is
            { State: SnapshotDailyCoverageState.NoEvidence, MissingEvidenceCount: 2, MissingDayCount: 3 },
            "Only missing timestamps do not establish coverage");
        check(SnapshotDailyCoverage.Summarize(day, day.AddDays(1), []) is
            { State: SnapshotDailyCoverageState.NoEvidence, CoveredDayCount: 0 },
            "Empty input is not a successful coverage result");
        check(SnapshotDailyCoverage.Summarize(day, day.AddDays(1), [to]) is
            { State: SnapshotDailyCoverageState.Ready, CoveredDayCount: 0, MissingDayCount: 1 },
            "Known out-of-window evidence is distinct from an absent timestamp");
        check(SnapshotDailyCoverage.Summarize(day, day.AddDays(SnapshotDailyCoverage.MaximumDays),
            Enumerable.Repeat<DateTimeOffset?>(from, SnapshotDailyCoverage.MaximumEntries)) is
            { State: SnapshotDailyCoverageState.Ready, ExpectedDayCount: SnapshotDailyCoverage.MaximumDays,
              CoveredDayCount: 1, MissingEvidenceCount: 0 }, "Both declared limits are inclusive");
        check(SnapshotDailyCoverage.Summarize(day, day.AddDays(1),
            Enumerable.Repeat<DateTimeOffset?>(from, SnapshotDailyCoverage.MaximumEntries + 1)) is
            { State: SnapshotDailyCoverageState.LimitExceeded, ExpectedDayCount: 1, MissingDayCount: null, CoveredDayCount: 0 },
            "Input beyond the bound cannot report incomplete statistics as coverage");
        check(Rejected(() => SnapshotDailyCoverage.Summarize(day, day, [])) &&
            Rejected(() => SnapshotDailyCoverage.Summarize(day, day.AddDays(-1), [])) &&
            Rejected(() => SnapshotDailyCoverage.Summarize(day, day.AddDays(SnapshotDailyCoverage.MaximumDays + 1), [])),
            "Empty, reversed, and oversized UTC day intervals are rejected");
    }

    private static bool Rejected(Action action)
    {
        try { action(); return false; }
        catch (ArgumentOutOfRangeException) { return true; }
    }
}
