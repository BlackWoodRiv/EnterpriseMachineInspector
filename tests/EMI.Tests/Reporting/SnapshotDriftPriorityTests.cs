using EMI.Reporting;

internal static class SnapshotDriftPriorityTests
{
    internal static void Run(Action<bool, string> check)
    {
        static SnapshotDriftOverview Counts(
            int added = 0, int removed = 0, int modified = 0, int unchanged = 0, int unknown = 0, int ambiguous = 0) =>
            new(SnapshotCompatibilityResult.Eligible, added, removed, modified, unchanged, unknown, ambiguous);

        check(SnapshotDriftPriority.Assess(Counts(added: 1, removed: 1, modified: 1, unchanged: 5), 3) is
            { State: SnapshotDriftPriorityState.ReviewPriority, ConfirmedChanges: 3, HasUncertainFields: false },
            "Threshold is inclusive and counts all confirmed change types, not unchanged fields");
        check(SnapshotDriftPriority.Assess(Counts(modified: 2, unknown: 9), 2) is
            { State: SnapshotDriftPriorityState.ReviewPriority, ConfirmedChanges: 2, HasUncertainFields: true },
            "Evidence that meets the threshold retains uncertainty context");
        check(SnapshotDriftPriority.Assess(Counts(modified: 1, ambiguous: 1), 2) is
            { State: SnapshotDriftPriorityState.Inconclusive, ConfirmedChanges: 1, HasUncertainFields: true },
            "Uncertain below-threshold evidence is not rated low priority");
        check(SnapshotDriftPriority.Assess(Counts(unchanged: 1, ambiguous: 1), 2) is
            { State: SnapshotDriftPriorityState.Inconclusive, ConfirmedChanges: 0 },
            "Zero observed changes does not imply absence of drift when evidence is uncertain");
        check(SnapshotDriftPriority.Assess(Counts(unknown: 1), 1) is
            { State: SnapshotDriftPriorityState.NoComparableEvidence, ConfirmedChanges: null, HasUncertainFields: true } &&
            SnapshotDriftPriority.Assess(Counts(), 1) is
            { State: SnapshotDriftPriorityState.NoComparableEvidence, ConfirmedChanges: null, HasUncertainFields: false },
            "Unknown-only and empty comparisons never produce a zero-drift verdict");
        check(SnapshotDriftPriority.Assess(Counts(unchanged: 4), 1).State == SnapshotDriftPriorityState.NoConfirmedDrift &&
            SnapshotDriftPriority.Assess(Counts(added: 1, unchanged: 4), 2).State ==
            SnapshotDriftPriorityState.BelowReviewThreshold, "Comparable conclusive results distinguish zero and some changes");
        var ineligible = Enum.GetValues<SnapshotCompatibilityResult>().First(value => value != SnapshotCompatibilityResult.Eligible);
        check(SnapshotDriftPriority.Assess(Counts(added: 99) with { Compatibility = ineligible }, 1) is
            { State: SnapshotDriftPriorityState.Ineligible, ConfirmedChanges: null } &&
            SnapshotDriftPriority.Assess(Counts(added: -1), 1) is
            { State: SnapshotDriftPriorityState.InvalidEvidence, ConfirmedChanges: null },
            "Ineligible and malformed evidence does not expose a change count");
        check(SnapshotDriftPriority.Assess(Counts(int.MaxValue, int.MaxValue, int.MaxValue), 3L * int.MaxValue) is
            { State: SnapshotDriftPriorityState.ReviewPriority, ConfirmedChanges: 3L * int.MaxValue },
            "Large valid aggregates do not overflow");
        check(Rejected(() => SnapshotDriftPriority.Assess(Counts(), 0)) &&
            Rejected(() => SnapshotDriftPriority.Assess(Counts(), -1)), "Nonpositive thresholds are rejected");
    }

    private static bool Rejected(Action action)
    {
        try { action(); return false; }
        catch (ArgumentOutOfRangeException) { return true; }
    }
}
