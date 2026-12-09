namespace EMI.Application.Analysis;

public readonly record struct DiagnosticBucketCoverageResult(bool ValidEvidence, int Occupied, int Empty, int Unavailable);

public static class DiagnosticBucketCoverage
{
    public const int MaxHours = 31 * 24;
    public const int MaxEvidence = DiagnosticTimeWindow.MaxEntries;

    /// <summary>
    /// Counts hourly UTC buckets in one explicit half-open interval. A timestamp establishes an
    /// occupied bucket. A caller-confirmed fully observed hour without a timestamp is empty;
    /// otherwise an unoccupied hour is unavailable. No dates, messages or rates are returned.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// The window is empty, reversed, unaligned to UTC hour boundaries, or longer than 31 days.
    /// </exception>
    public static DiagnosticBucketCoverageResult Evaluate(DiagnosticTrendWindow window,
        IEnumerable<DateTimeOffset> observedTimestamps, IEnumerable<DateTimeOffset> fullyObservedHourStarts)
    {
        ArgumentNullException.ThrowIfNull(observedTimestamps);
        ArgumentNullException.ThrowIfNull(fullyObservedHourStarts);

        long from = window.FromInclusive.UtcTicks, to = window.ToExclusive.UtcTicks;
        const long hour = TimeSpan.TicksPerHour;
        if (from >= to || from % hour != 0 || to % hour != 0 || (to - from) / hour > MaxHours)
            throw new ArgumentException("Expected a positive UTC-hour-aligned interval of at most 31 days.", nameof(window));

        int hours = (int)((to - from) / hour);
        var buckets = new BucketEvidence[hours];
        int seen = 0;
        foreach (var start in fullyObservedHourStarts)
        {
            long at = start.UtcTicks;
            if (++seen > MaxEvidence || at < from || at >= to || at % hour != 0)
                return default;
            buckets[(int)((at - from) / hour)] = BucketEvidence.ObservedEmpty;
        }

        foreach (var timestamp in observedTimestamps)
        {
            if (++seen > MaxEvidence)
                return default;
            long at = timestamp.UtcTicks;
            if (at >= from && at < to)
                buckets[(int)((at - from) / hour)] = BucketEvidence.Occupied;
        }

        int occupied = buckets.Count(bucket => bucket == BucketEvidence.Occupied);
        int empty = buckets.Count(bucket => bucket == BucketEvidence.ObservedEmpty);
        return new(true, occupied, empty, hours - occupied - empty);
    }

    private enum BucketEvidence : byte { Unavailable, ObservedEmpty, Occupied }
}
