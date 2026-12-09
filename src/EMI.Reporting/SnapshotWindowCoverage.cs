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

    /// <summary>
    /// Returns the longest uncovered duration in the half-open review window using
    /// caller-supplied half-open coverage intervals. An empty set leaves the whole
    /// window uncovered. A fully covered window returns zero.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// A window or interval has nonpositive duration, or more than 512 intervals are supplied.
    /// </exception>
    public static TimeSpan LongestUncoveredSpan(
        DateTimeOffset fromInclusive, DateTimeOffset toExclusive,
        IEnumerable<(DateTimeOffset FromInclusive, DateTimeOffset ToExclusive)> coverage)
    {
        ArgumentNullException.ThrowIfNull(coverage);
        long from = fromInclusive.UtcTicks;
        long to = toExclusive.UtcTicks;
        if (from >= to)
            throw new ArgumentException("The review window must have a positive duration.", nameof(toExclusive));

        var intervals = new List<(long Start, long End)>();
        int seen = 0;
        foreach (var (start, end) in coverage)
        {
            if (++seen > MaximumEntries)
                throw new ArgumentException("The coverage interval limit was exceeded.", nameof(coverage));
            if (start >= end)
                throw new ArgumentException("Coverage intervals must have a positive duration.", nameof(coverage));

            long clippedStart = Math.Max(from, start.UtcTicks);
            long clippedEnd = Math.Min(to, end.UtcTicks);
            if (clippedStart < clippedEnd)
                intervals.Add((clippedStart, clippedEnd));
        }

        intervals.Sort();
        long coveredThrough = from;
        long longestGap = 0;
        foreach (var (start, end) in intervals)
        {
            longestGap = Math.Max(longestGap, start - coveredThrough);
            coveredThrough = Math.Max(coveredThrough, end);
        }

        return TimeSpan.FromTicks(Math.Max(longestGap, to - coveredThrough));
    }
}
