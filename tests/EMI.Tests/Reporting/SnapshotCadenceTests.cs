using EMI.Reporting;

internal static class SnapshotCadenceTests
{
    internal static void Run(Action<bool, string> check)
    {
        var start = new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero);
        var cadence = SnapshotCadence.Summarize(
            [start.AddHours(5), start.ToOffset(TimeSpan.FromHours(2)), start.AddHours(2), start]);
        check(cadence is { State: SnapshotCadenceState.Ready, ObservedCount: 4, MissingCount: 0, EqualInstantIntervals: 1 },
            "Snapshot cadence sorts UTC instants and retains equal-instant intervals");
        check(cadence.ObservedSpan == TimeSpan.FromHours(5) && cadence.ShortestObservedInterval == TimeSpan.Zero &&
            cadence.MedianObservedInterval == TimeSpan.FromHours(2) &&
            cadence.LongestObservedInterval == TimeSpan.FromHours(3), "Snapshot cadence aggregates sorted gaps");
        var partial = SnapshotCadence.Summarize([null, start.AddTicks(3), start, start.AddTicks(1)]);
        check(partial is { State: SnapshotCadenceState.Partial, MissingCount: 1, ObservedCount: 3 } &&
            partial.MedianObservedInterval == TimeSpan.FromTicks(1),
            "Missing evidence stays explicit and a half-tick median rounds down");
        var sparse = SnapshotCadence.Summarize([null, start]);
        check(sparse is
        {
            State: SnapshotCadenceState.InsufficientEvidence, ObservedCount: 1, MissingCount: 1,
            ObservedSpan: null, ShortestObservedInterval: null, MedianObservedInterval: null, LongestObservedInterval: null
        }, "A single observed timestamp does not imply a zero interval");
        check(SnapshotCadence.Summarize([]) is { State: SnapshotCadenceState.InsufficientEvidence, ObservedCount: 0 },
            "An empty timestamp sequence has insufficient cadence evidence");
        check(SnapshotCadence.Summarize([null, null]) is
            { State: SnapshotCadenceState.InsufficientEvidence, ObservedCount: 0, MissingCount: 2 },
            "All missing timestamps are accounted for");
        var extremes = SnapshotCadence.Summarize([DateTimeOffset.MaxValue, DateTimeOffset.MinValue]);
        check(extremes.MedianObservedInterval == DateTimeOffset.MaxValue - DateTimeOffset.MinValue,
            "The complete date range is supported without arithmetic overflow");
        check(SnapshotCadence.Summarize(Enumerable.Repeat<DateTimeOffset?>(start, SnapshotCadence.MaximumEntries)) is
            { State: SnapshotCadenceState.Ready, EqualInstantIntervals: SnapshotCadence.MaximumEntries - 1 },
            "The documented limit is inclusive");
        check(SnapshotCadence.Summarize(Enumerable.Repeat<DateTimeOffset?>(null, SnapshotCadence.MaximumEntries + 1)) is
            { State: SnapshotCadenceState.LimitExceeded, ObservedCount: 0, MissingCount: 0, MedianObservedInterval: null },
            "Missing entries count against the budget without disclosing partial statistics");

        check(SnapshotCadence.Summarize([start.AddTicks(1), start, start.ToOffset(TimeSpan.FromHours(2)), null, start])
            is { ObservedCount: 4, MissingCount: 1, UniqueTimestampCount: 2, DuplicateTimestampCount: 2 },
            "Exact UTC duplicates are counted separately from unique instants and missing entries");
        check(SnapshotCadence.Summarize([start, start, start]) is
            { UniqueTimestampCount: 1, DuplicateTimestampCount: 2 },
            "An entirely repeated instant contributes one unique timestamp");
        check(SnapshotCadence.Summarize([null]) is { UniqueTimestampCount: 0, DuplicateTimestampCount: 0 } &&
            SnapshotCadence.Summarize(Enumerable.Repeat<DateTimeOffset?>(start, SnapshotCadence.MaximumEntries + 1))
            is { UniqueTimestampCount: 0, DuplicateTimestampCount: 0, State: SnapshotCadenceState.LimitExceeded },
            "Missing and rejected inputs expose no timestamp counts");
    }
}
