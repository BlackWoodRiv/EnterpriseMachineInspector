namespace EMI.Reporting;

public enum SnapshotDriftPriorityState
{
    Ineligible,
    InvalidEvidence,
    NoComparableEvidence,
    Inconclusive,
    NoConfirmedDrift,
    BelowReviewThreshold,
    ReviewPriority
}

public readonly record struct SnapshotDriftPriorityResult(
    SnapshotDriftPriorityState State, long? ConfirmedChanges, bool HasUncertainFields);

/// <summary>Classifies review priority for supplied aggregate field-comparison evidence.</summary>
public static class SnapshotDriftPriority
{
    /// <summary>
    /// A positive threshold is inclusive and applies to added, removed and modified fields only.
    /// Once the confirmed count meets it, unknown fields cannot undo that result.
    /// Below threshold, uncertain fields prevent a conclusive no-drift or low-priority result.
    /// This does not establish completeness beyond the supplied comparison.
    /// </summary>
    public static SnapshotDriftPriorityResult Assess(SnapshotDriftOverview overview, long reviewThreshold)
    {
        ArgumentNullException.ThrowIfNull(overview);
        if (reviewThreshold <= 0)
            throw new ArgumentOutOfRangeException(nameof(reviewThreshold));

        if (overview.Compatibility != SnapshotCompatibilityResult.Eligible)
            return new(SnapshotDriftPriorityState.Ineligible, null, false);
        if (overview.Added < 0 || overview.Removed < 0 || overview.Modified < 0 ||
            overview.Unchanged < 0 || overview.Unknown < 0 || overview.Ambiguous < 0)
            return new(SnapshotDriftPriorityState.InvalidEvidence, null, false);

        long changes = (long)overview.Added + overview.Removed + overview.Modified;
        bool uncertain = overview.HasUncertainFields;
        if (changes == 0 && overview.Unchanged == 0)
            return new(SnapshotDriftPriorityState.NoComparableEvidence, null, uncertain);
        if (changes >= reviewThreshold)
            return new(SnapshotDriftPriorityState.ReviewPriority, changes, uncertain);
        if (uncertain)
            return new(SnapshotDriftPriorityState.Inconclusive, changes, true);
        return new(changes == 0 ? SnapshotDriftPriorityState.NoConfirmedDrift
            : SnapshotDriftPriorityState.BelowReviewThreshold, changes, false);
    }
}
