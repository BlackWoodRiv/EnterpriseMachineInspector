using EMI.Reporting;

internal static class SnapshotTimelineTests
{
    internal static void Run(Action<bool, string> check)
    {
        var firstId = Guid.Parse("00000000-0000-0000-0000-000000000001");
        var secondId = Guid.Parse("00000000-0000-0000-0000-000000000002");
        var thirdId = Guid.Parse("00000000-0000-0000-0000-000000000003");
        var first = new SnapshotTimelineEntry(firstId, new(2026, 12, 9, 6, 30, 0, TimeSpan.FromHours(2)));
        var second = new SnapshotTimelineEntry(secondId, new(2026, 12, 9, 4, 30, 0, TimeSpan.Zero));
        var third = new SnapshotTimelineEntry(thirdId, new(2026, 12, 9, 5, 0, 0, TimeSpan.Zero));

        var timeline = SnapshotTimeline.Build([third, second, first]);
        check(timeline.State == SnapshotTimelineState.Ready &&
            timeline.Entries.Select(entry => entry.SnapshotId).SequenceEqual([firstId, secondId, thirdId]),
            "Snapshot timeline: UTC instant order uses snapshot ID as the tie-break");
        check(timeline.Entries.All(entry => entry.CapturedAt.Offset == TimeSpan.Zero) &&
            first.CapturedAt.Offset == TimeSpan.FromHours(2),
            "Snapshot timeline: normalize output to UTC without editing input");
        check(SnapshotTimeline.Build([first, first with { CapturedAt = second.CapturedAt.AddDays(1) }]) is
            { State: SnapshotTimelineState.DuplicateIdentity, Entries.Count: 0 },
            "Snapshot timeline: repeated identity rejects all entries, even if timestamps differ");
        check(SnapshotTimeline.Build([first, second with { SnapshotId = Guid.Empty }]) is
            { State: SnapshotTimelineState.InvalidIdentity, Entries.Count: 0 },
            "Snapshot timeline: empty ID rejects all entries");
        check(SnapshotTimeline.Build(Enumerable.Repeat(first, SnapshotTimeline.MaximumEntries + 1).ToArray()) is
            { State: SnapshotTimelineState.LimitExceeded, Entries.Count: 0 },
            "Snapshot timeline: bound is enforced before consuming identities");
        check(SnapshotTimeline.Build([]) is { State: SnapshotTimelineState.Ready, Entries.Count: 0 },
            "Snapshot timeline: empty collection reports no entries, not missing snapshots");
    }
}
