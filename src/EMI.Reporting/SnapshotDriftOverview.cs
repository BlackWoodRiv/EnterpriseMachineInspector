namespace EMI.Reporting;

public sealed record SnapshotDriftOverview(
    SnapshotCompatibilityResult Compatibility,
    int Added,
    int Removed,
    int Modified,
    int Unchanged,
    int Unknown,
    int Ambiguous)
{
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
}
