using EMI.Reporting;

internal static class SnapshotCadencePolicyTests
{
    internal static void Run(Action<bool, string> check)
    {
        var start = new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero);
        var span = TimeSpan.FromMinutes(10);
        var complete = SnapshotCadence.Summarize([start + span, start, start + span + span]);
        check(SnapshotCadencePolicy.Evaluate(complete, 3, span) == SnapshotCadencePolicyResult.Pass,
            "The exact minimum count and maximum interval are inclusive");
        check(SnapshotCadencePolicy.Evaluate(complete, 4, span) == SnapshotCadencePolicyResult.TooFewObservedSnapshots,
            "Complete evidence below the count threshold fails");
        check(SnapshotCadencePolicy.Evaluate(complete, 3, span - TimeSpan.FromTicks(1)) ==
            SnapshotCadencePolicyResult.ObservedIntervalExceeded, "A gap one tick above the interval limit fails");
        var repeated = SnapshotCadence.Summarize([start, start.ToOffset(TimeSpan.FromHours(4))]);
        check(SnapshotCadencePolicy.Evaluate(repeated, 2, TimeSpan.Zero) == SnapshotCadencePolicyResult.Pass,
            "An explicit zero gap limit accepts same-instant entries");
        check(SnapshotCadencePolicy.Evaluate(SnapshotCadence.Summarize([start]), 2, span) ==
            SnapshotCadencePolicyResult.TooFewObservedSnapshots, "Complete single-entry evidence fails the count minimum");
        var partial = SnapshotCadence.Summarize([start, null, start + span]);
        check(SnapshotCadencePolicy.Evaluate(partial, 2, span) == SnapshotCadencePolicyResult.Unknown &&
            SnapshotCadencePolicy.Evaluate(partial, 3, TimeSpan.Zero) == SnapshotCadencePolicyResult.Unknown,
            "Missing evidence cannot certify success or imply a failure");
        var limit = SnapshotCadence.Summarize(Enumerable.Repeat<DateTimeOffset?>(start, SnapshotCadence.MaximumEntries + 1));
        check(SnapshotCadencePolicy.Evaluate(limit, 2, span) == SnapshotCadencePolicyResult.Unknown,
            "An over-limit cadence does not support a policy decision");
        check(SnapshotCadencePolicy.Evaluate(complete with { LongestObservedInterval = null }, 2, span) ==
            SnapshotCadencePolicyResult.Unknown &&
            SnapshotCadencePolicy.Evaluate(complete with { MissingCount = 1 }, 2, span) ==
            SnapshotCadencePolicyResult.Unknown, "Inconsistent aggregate input cannot pass");
        check(Rejected(() => SnapshotCadencePolicy.Evaluate(complete, 1, span)) &&
            Rejected(() => SnapshotCadencePolicy.Evaluate(complete, SnapshotCadence.MaximumEntries + 1, span)) &&
            Rejected(() => SnapshotCadencePolicy.Evaluate(complete, 2, TimeSpan.FromTicks(-1))),
            "Invalid caller thresholds are rejected");
    }

    private static bool Rejected(Action action)
    {
        try { action(); return false; }
        catch (ArgumentOutOfRangeException) { return true; }
    }
}
