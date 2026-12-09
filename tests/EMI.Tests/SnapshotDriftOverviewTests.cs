using EMI.Reporting;

internal static class SnapshotDriftOverviewTests
{
    internal static void Run(Action<bool, string> check)
    {
        static SnapshotFieldDelta Field(string key, SnapshotFieldChange change) => new(new("02", "fixture", key), change);

        var changes = SnapshotDriftOverview.Summarize(new(SnapshotCompatibilityResult.Eligible,
        [
            Field("added", SnapshotFieldChange.Added),
            Field("removed", SnapshotFieldChange.Removed),
            Field("modified", SnapshotFieldChange.Modified),
            Field("same", SnapshotFieldChange.Unchanged),
            Field("unknown", SnapshotFieldChange.Unknown),
            Field("ambiguous", SnapshotFieldChange.Ambiguous)
        ]));
        check(changes is { Added: 1, Removed: 1, Modified: 1, Unchanged: 1, Unknown: 1, Ambiguous: 1 },
            "Snapshot overview retains each change count without retaining identifiers");
        check(changes is { HasConfirmedChanges: true, HasComparableFields: true, HasUncertainFields: true },
            "Confirmed changes and uncertain fields can coexist");

        var ambiguous = SnapshotDriftOverview.Summarize(new(SnapshotCompatibilityResult.Eligible,
        [
            Field("duplicate", SnapshotFieldChange.Added),
            Field("duplicate", SnapshotFieldChange.Removed)
        ]));
        check(ambiguous is { Added: 0, Removed: 0, Ambiguous: 1, HasComparableFields: false, HasUncertainFields: true },
            "Duplicate keys cannot produce false confirmed drift");

        var empty = SnapshotDriftOverview.Summarize(new(SnapshotCompatibilityResult.Eligible, []));
        check(empty is { HasConfirmedChanges: false, HasComparableFields: false, HasUncertainFields: false },
            "An empty comparison does not imply comparable evidence");
        var unchanged = SnapshotDriftOverview.Summarize(new(SnapshotCompatibilityResult.Eligible,
            [Field("same", SnapshotFieldChange.Unchanged)]));
        check(unchanged is { HasConfirmedChanges: false, HasComparableFields: true, HasUncertainFields: false },
            "Unchanged evidence stays distinguishable from unavailable evidence");

        var rejected = Enum.GetValues<SnapshotCompatibilityResult>().First(value => value != SnapshotCompatibilityResult.Eligible);
        var incompatible = SnapshotDriftOverview.Summarize(new(rejected, [Field("stray", SnapshotFieldChange.Added)]));
        check(incompatible.Compatibility == rejected && !incompatible.HasComparableFields && !incompatible.HasUncertainFields,
            "Ineligible comparisons ignore any supplied deltas and preserve incompatibility");
    }
}
