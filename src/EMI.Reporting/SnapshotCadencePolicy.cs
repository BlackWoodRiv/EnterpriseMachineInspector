namespace EMI.Reporting;

public enum SnapshotCadencePolicyResult
{
    Pass,
    TooFewObservedSnapshots,
    ObservedIntervalExceeded,
    Unknown
}

/// <summary>Evaluates caller-supplied snapshot cadence evidence, not host or storage health.</summary>
public static class SnapshotCadencePolicy
{
    /// <summary>
    /// Accepts complete supplied evidence when it meets the minimum observed count and inclusive
    /// maximum interval. Missing timestamps make the result unknown because they could alter
    /// either the observed count or an apparent gap. This does not certify external completeness.
    /// </summary>
    public static SnapshotCadencePolicyResult Evaluate(
        SnapshotCadence cadence, int minimumObservedCount, TimeSpan maximumObservedInterval)
    {
        ArgumentNullException.ThrowIfNull(cadence);
        if (minimumObservedCount is < 2 or > SnapshotCadence.MaximumEntries)
            throw new ArgumentOutOfRangeException(nameof(minimumObservedCount));
        if (maximumObservedInterval < TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(maximumObservedInterval));

        if (cadence.MissingCount != 0 || cadence.ObservedCount is < 0 or > SnapshotCadence.MaximumEntries)
            return SnapshotCadencePolicyResult.Unknown;

        if (cadence is
            {
                State: SnapshotCadenceState.InsufficientEvidence,
                ObservedCount: < 2, EqualInstantIntervals: 0, ObservedSpan: null,
                ShortestObservedInterval: null, MedianObservedInterval: null, LongestObservedInterval: null
            })
            return SnapshotCadencePolicyResult.TooFewObservedSnapshots;

        if (cadence.State != SnapshotCadenceState.Ready || cadence.ObservedCount < 2 ||
            cadence.EqualInstantIntervals < 0 || cadence.EqualInstantIntervals >= cadence.ObservedCount ||
            cadence.ShortestObservedInterval is not { } shortest || cadence.MedianObservedInterval is not { } median ||
            cadence.LongestObservedInterval is not { } longest || cadence.ObservedSpan is not { } span ||
            shortest < TimeSpan.Zero || shortest > median || median > longest || longest > span ||
            (shortest == TimeSpan.Zero) != (cadence.EqualInstantIntervals > 0) ||
            (longest == TimeSpan.Zero) != (cadence.EqualInstantIntervals == cadence.ObservedCount - 1))
            return SnapshotCadencePolicyResult.Unknown;

        // The reported span is the sum of adjacent intervals. Zero intervals are
        // counted explicitly; the observed extrema must each fit in that sum.
        // Decimal arithmetic avoids overflow for caller-supplied TimeSpan values.
        int positiveIntervals = cadence.ObservedCount - 1 - cadence.EqualInstantIntervals;
        decimal minimumPositiveTicks = shortest.Ticks == 0 ? 1m : shortest.Ticks;
        decimal minimumSpanTicks = positiveIntervals == 0 ? 0m :
            longest.Ticks + (positiveIntervals - 1) * minimumPositiveTicks;
        decimal maximumSpanTicks = positiveIntervals == 0 ? 0m :
            shortest.Ticks == 0 ? positiveIntervals * (decimal)longest.Ticks :
            shortest.Ticks + (positiveIntervals - 1) * (decimal)longest.Ticks;
        if (span.Ticks < minimumSpanTicks || span.Ticks > maximumSpanTicks ||
            span.Ticks > DateTimeOffset.MaxValue.UtcTicks)
            return SnapshotCadencePolicyResult.Unknown;

        if (cadence.ObservedCount < minimumObservedCount)
            return SnapshotCadencePolicyResult.TooFewObservedSnapshots;
        return longest > maximumObservedInterval
            ? SnapshotCadencePolicyResult.ObservedIntervalExceeded
            : SnapshotCadencePolicyResult.Pass;
    }
}
