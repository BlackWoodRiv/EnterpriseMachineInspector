namespace EMI.Reporting;

public enum SnapshotExclusionReason { OutsideReviewScope, Transient, Sensitive }

public readonly record struct SnapshotFieldExclusion(SnapshotFieldKey Key, SnapshotExclusionReason Reason);

public readonly record struct SnapshotExclusionCount(SnapshotExclusionReason Reason, int Fields);

public sealed record SnapshotDriftWithExclusions(
    SnapshotDriftOverview Retained, int ExcludedFields, int UnmatchedRequests, IReadOnlyList<SnapshotExclusionCount> Reasons);

public sealed record SnapshotDriftOverview(
    SnapshotCompatibilityResult Compatibility,
    int Added,
    int Removed,
    int Modified,
    int Unchanged,
    int Unknown,
    int Ambiguous)
{
    /// <summary>Stable fields with a confirmed addition, removal, or modification.</summary>
    public long ConfirmedChangedFields => (long)Added + Removed + Modified;

    /// <summary>Fields whose evidence is unknown or ambiguous.</summary>
    public long UncomparableFields => (long)Unknown + Ambiguous;

    public bool HasConfirmedChanges => Added != 0 || Removed != 0 || Modified != 0;

    public bool HasComparableFields => HasConfirmedChanges || Unchanged != 0;

    public bool HasUncertainFields => Unknown != 0 || Ambiguous != 0;

    /// <summary>
    /// Summarizes an existing comparison without retaining field keys, values, or
    /// evidence identifiers. Ineligible comparisons do not supply counts.
    /// </summary>
    public static SnapshotDriftOverview Summarize(SnapshotFieldComparison comparison)
    {
        ArgumentNullException.ThrowIfNull(comparison);
        if (comparison.Compatibility != SnapshotCompatibilityResult.Eligible)
            return new(comparison.Compatibility, 0, 0, 0, 0, 0, 0);

        Dictionary<SnapshotFieldKey, SnapshotFieldChange> changes = [];
        foreach (var field in comparison.Fields)
        {
            // Duplicate evidence must not inflate counts or imply a confirmed change.
            if (!changes.TryAdd(field.Key, field.Change))
                changes[field.Key] = SnapshotFieldChange.Ambiguous;
        }

        int added = 0, removed = 0, modified = 0, unchanged = 0, unknown = 0, ambiguous = 0;
        foreach (var change in changes.Values)
        {
            switch (change)
            {
                case SnapshotFieldChange.Added: added++; break;
                case SnapshotFieldChange.Removed: removed++; break;
                case SnapshotFieldChange.Modified: modified++; break;
                case SnapshotFieldChange.Unchanged: unchanged++; break;
                case SnapshotFieldChange.Ambiguous: ambiguous++; break;
                default: unknown++; break;
            }
        }

        return new(comparison.Compatibility, added, removed, modified, unchanged, unknown, ambiguous);
    }

    public const int MaximumReviewRows = 4096;

    /// <summary>
    /// Excludes explicitly supplied keys from an existing comparison. Each reason counts unique
    /// matched keys; a key with several reasons counts only once in the excluded total. Results
    /// retain no field, entity or observation identifiers.
    /// </summary>
    public static SnapshotDriftWithExclusions? SummarizeWithExclusions(SnapshotFieldComparison comparison,
        IReadOnlyList<SnapshotFieldExclusion> exclusions)
    {
        ArgumentNullException.ThrowIfNull(comparison);
        ArgumentNullException.ThrowIfNull(exclusions);
        if (comparison.Compatibility != SnapshotCompatibilityResult.Eligible)
            return new(Summarize(comparison), 0, 0, []);
        if (comparison.Fields.Count > MaximumReviewRows || exclusions.Count > MaximumReviewRows ||
            comparison.Fields.Any(field => field?.Key is null))
            return null;

        var compared = comparison.Fields.Select(field => field.Key).ToHashSet();
        var excluded = new HashSet<SnapshotFieldKey>();
        var requests = new HashSet<SnapshotFieldExclusion>();
        var counts = new SortedDictionary<SnapshotExclusionReason, int>();
        int unmatched = 0;
        foreach (var row in exclusions)
        {
            if (row.Key is null || !Enum.IsDefined(row.Reason))
                return null;
            if (!requests.Add(row))
                continue;
            if (!compared.Contains(row.Key))
            {
                unmatched++;
                continue;
            }
            excluded.Add(row.Key);
            counts[row.Reason] = counts.GetValueOrDefault(row.Reason) + 1;
        }
        var retained = Summarize(comparison with
        {
            Fields = comparison.Fields.Where(field => !excluded.Contains(field.Key)).ToArray()
        });
        return new(retained, excluded.Count, unmatched,
            Array.AsReadOnly(counts.Select(pair => new SnapshotExclusionCount(pair.Key, pair.Value)).ToArray()));
    }
}
