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

        check(changes is { ConfirmedChangedFields: 3, UncomparableFields: 2 },
            "Changed, unchanged and uncomparable stable fields are counted independently");
        using var normalized = System.Text.Json.JsonDocument.Parse(System.Text.Json.JsonSerializer.Serialize(changes));
        check(normalized.RootElement.GetProperty(nameof(SnapshotDriftOverview.ConfirmedChangedFields)).GetInt64() == 3 &&
            normalized.RootElement.GetProperty(nameof(SnapshotDriftOverview.UncomparableFields)).GetInt64() == 2,
            "The normalized drift output exposes both aggregate counts");
        var large = new SnapshotDriftOverview(SnapshotCompatibilityResult.Eligible,
            int.MaxValue, int.MaxValue, int.MaxValue, 0, int.MaxValue, int.MaxValue);
        check(large.ConfirmedChangedFields == 3L * int.MaxValue && large.UncomparableFields == 2L * int.MaxValue,
            "Both aggregate counts use 64-bit arithmetic");

        var ambiguous = SnapshotDriftOverview.Summarize(new(SnapshotCompatibilityResult.Eligible,
        [
            Field("duplicate", SnapshotFieldChange.Added),
            Field("duplicate", SnapshotFieldChange.Removed)
        ]));
        check(ambiguous is { Added: 0, Removed: 0, Ambiguous: 1, ConfirmedChangedFields: 0, UncomparableFields: 1, HasComparableFields: false, HasUncertainFields: true },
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
        check(incompatible.Compatibility == rejected && incompatible is { ConfirmedChangedFields: 0, UncomparableFields: 0 } &&
            !incompatible.HasComparableFields && !incompatible.HasUncertainFields,
            "Ineligible comparisons ignore any supplied deltas and preserve incompatibility");

        var protectedField = Field("raw-field-sentinel", SnapshotFieldChange.Added);
        var transientField = Field("transient-field-sentinel", SnapshotFieldChange.Removed);
        var reduction = new SnapshotFieldComparison(SnapshotCompatibilityResult.Eligible,
            [protectedField, transientField, Field("retained-sentinel", SnapshotFieldChange.Unchanged), protectedField]);
        var filtered = SnapshotDriftOverview.SummarizeWithExclusions(reduction, [
            new(protectedField.Key, SnapshotExclusionReason.Sensitive),
            new(protectedField.Key, SnapshotExclusionReason.Sensitive),
            new(protectedField.Key, SnapshotExclusionReason.Transient),
            new(transientField.Key, SnapshotExclusionReason.Transient),
            new(new SnapshotFieldKey("03", "unmatched-entity", "unmatched-field"), SnapshotExclusionReason.OutsideReviewScope)
        ]);
        check(filtered is { ExcludedFields: 2, UnmatchedRequests: 1, Retained: { Unchanged: 1, Added: 0, Removed: 0 } } &&
            filtered.Reasons.SequenceEqual([new(SnapshotExclusionReason.Transient, 2),
                new(SnapshotExclusionReason.Sensitive, 1)]) &&
            !System.Text.Json.JsonSerializer.Serialize(filtered).Contains("sentinel", StringComparison.Ordinal),
            "Explicit field exclusions deduplicate overlapping reasons and omit every raw key");
        check(SnapshotDriftOverview.SummarizeWithExclusions(reduction,
                [new(protectedField.Key, (SnapshotExclusionReason)99)]) is null &&
            SnapshotDriftOverview.SummarizeWithExclusions(reduction, new SnapshotFieldExclusion[
                SnapshotDriftOverview.MaximumReviewRows + 1]) is null &&
            SnapshotDriftOverview.SummarizeWithExclusions(new(rejected, [protectedField]),
                [new(protectedField.Key, SnapshotExclusionReason.Sensitive)]) is
                { ExcludedFields: 0, Reasons.Count: 0, Retained.HasComparableFields: false },
            "Invalid, oversized or ineligible comparisons never emit partial exclusion counts");
    }
}
