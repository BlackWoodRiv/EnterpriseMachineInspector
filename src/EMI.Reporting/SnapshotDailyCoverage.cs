namespace EMI.Reporting;

public enum SnapshotDailyCoverageState
{
    Ready,
    Partial,
    NoEvidence,
    LimitExceeded
}

/// <summary>Counts UTC review days covered by supplied snapshot timestamps, without exposing dates.</summary>
public sealed record SnapshotDailyCoverage(
    SnapshotDailyCoverageState State, int ExpectedDayCount, int CoveredDayCount,
    int? MissingDayCount, int MissingEvidenceCount)
{
    public const int MaximumDays = 366;
    public const int MaximumEntries = 512;

    /// <summary>
    /// Counts each distinct UTC day in [fromInclusiveUtc, toExclusiveUtc) once.
    /// MissingDayCount is the number of review days without an observed in-window snapshot,
    /// not proof that no capture exists. It is unavailable if input exceeds the entry limit.
    /// </summary>
    public static SnapshotDailyCoverage Summarize(
        DateOnly fromInclusiveUtc, DateOnly toExclusiveUtc, IEnumerable<DateTimeOffset?> timestamps)
    {
        ArgumentNullException.ThrowIfNull(timestamps);
        int start = fromInclusiveUtc.DayNumber;
        int days = toExclusiveUtc.DayNumber - start;
        if (days is < 1 or > MaximumDays)
            throw new ArgumentOutOfRangeException(nameof(toExclusiveUtc), "Review window must span 1 to 366 UTC days.");

        var covered = new HashSet<int>();
        int seen = 0, missingEvidence = 0;
        foreach (var timestamp in timestamps)
        {
            if (++seen > MaximumEntries)
                return new(SnapshotDailyCoverageState.LimitExceeded, days, 0, null, 0);
            if (timestamp is not { } value)
            {
                missingEvidence++;
                continue;
            }

            int dayOffset = DateOnly.FromDateTime(value.UtcDateTime).DayNumber - start;
            if (dayOffset >= 0 && dayOffset < days)
                covered.Add(dayOffset);
        }

        var state = seen == missingEvidence ? SnapshotDailyCoverageState.NoEvidence
            : missingEvidence > 0 ? SnapshotDailyCoverageState.Partial
            : SnapshotDailyCoverageState.Ready;
        return new(state, days, covered.Count, days - covered.Count, missingEvidence);
    }
}
