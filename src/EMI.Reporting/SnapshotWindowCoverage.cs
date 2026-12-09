namespace EMI.Reporting;

public enum SnapshotWindowCoverageState
{
    Ready,
    Partial,
    NoEvidence,
    LimitExceeded
}

/// <summary>Counts supplied timestamps by position relative to a review window.</summary>
public sealed record SnapshotWindowCoverage(
    SnapshotWindowCoverageState State, int Before, int Inside, int After, int Missing)
{
    public const int MaximumEntries = 512;

    /// <summary>
    /// Compares absolute UTC instants against [from, to); an instant at the end counts as after.
    /// Counts include repeated timestamps. Missing entries prohibit a complete result.
    /// This does not inspect storage or establish snapshot identity or completeness outside the supplied set.
    /// </summary>
    public static SnapshotWindowCoverage Summarize(
        DateTimeOffset fromInclusive, DateTimeOffset toExclusive, IEnumerable<DateTimeOffset?> timestamps)
    {
        ArgumentNullException.ThrowIfNull(timestamps);
        long from = fromInclusive.UtcTicks;
        long to = toExclusive.UtcTicks;
        if (from >= to)
            throw new ArgumentException("The review window must have a positive duration.", nameof(toExclusive));

        int seen = 0, before = 0, inside = 0, after = 0, missing = 0;
        foreach (var timestamp in timestamps)
        {
            if (++seen > MaximumEntries)
                return new(SnapshotWindowCoverageState.LimitExceeded, 0, 0, 0, 0);

            if (timestamp is not { } value)
                missing++;
            else if (value.UtcTicks < from)
                before++;
            else if (value.UtcTicks < to)
                inside++;
            else
                after++;
        }

        var state = seen == missing ? SnapshotWindowCoverageState.NoEvidence
            : missing > 0 ? SnapshotWindowCoverageState.Partial
            : SnapshotWindowCoverageState.Ready;
        return new(state, before, inside, after, missing);
    }
}
