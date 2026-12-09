namespace EMI.Reporting;

public enum SnapshotCadenceState
{
    Ready,
    Partial,
    InsufficientEvidence,
    LimitExceeded
}

/// <summary>Aggregates observed snapshot intervals without retaining IDs or timestamps.</summary>
public sealed record SnapshotCadence(
    SnapshotCadenceState State,
    int ObservedCount,
    int MissingCount,
    int EqualInstantIntervals,
    TimeSpan? ObservedSpan,
    TimeSpan? ShortestObservedInterval,
    TimeSpan? MedianObservedInterval,
    TimeSpan? LongestObservedInterval)
{
    public const int MaximumEntries = 512;

    /// <summary>Number of observed entries beyond the first at each exact UTC instant.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public int DuplicateTimestampCount => EqualInstantIntervals;

    /// <summary>Number of distinct observed UTC instants, excluding missing timestamps.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public int UniqueTimestampCount => ObservedCount - DuplicateTimestampCount;

    /// <summary>
    /// Orders at most 512 supplied timestamps by UTC instant. A null is missing evidence;
    /// gaps are between adjacent known timestamps and may span unobserved snapshots.
    /// Equal instants contribute a zero interval. Half-tick medians round down.
    /// This does not establish snapshot integrity, completeness, or machine identity.
    /// </summary>
    public static SnapshotCadence Summarize(IEnumerable<DateTimeOffset?> timestamps)
    {
        ArgumentNullException.ThrowIfNull(timestamps);
        var known = new List<long>();
        int missing = 0;
        foreach (var timestamp in timestamps)
        {
            if (known.Count + missing == MaximumEntries)
                return new(SnapshotCadenceState.LimitExceeded, 0, 0, 0, null, null, null, null);
            if (timestamp is { } value)
                known.Add(value.UtcTicks);
            else
                missing++;
        }

        if (known.Count < 2)
            return new(SnapshotCadenceState.InsufficientEvidence, known.Count, missing, 0, null, null, null, null);

        known.Sort();
        var intervals = new long[known.Count - 1];
        int equal = 0;
        for (int i = 0; i < intervals.Length; i++)
        {
            intervals[i] = known[i + 1] - known[i];
            if (intervals[i] == 0)
                equal++;
        }
        Array.Sort(intervals);
        long upper = intervals[intervals.Length / 2];
        long lower = intervals[(intervals.Length - 1) / 2];
        long median = lower + (upper - lower) / 2;
        return new(missing == 0 ? SnapshotCadenceState.Ready : SnapshotCadenceState.Partial,
            known.Count, missing, equal, TimeSpan.FromTicks(known[^1] - known[0]), TimeSpan.FromTicks(intervals[0]),
            TimeSpan.FromTicks(median), TimeSpan.FromTicks(intervals[^1]));
    }
}
