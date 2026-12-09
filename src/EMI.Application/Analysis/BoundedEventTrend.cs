namespace EMI.Application.Analysis;

public enum EventTrendCoverage { Complete, Partial, Unobserved, AccessDenied, Unavailable }

/// <summary>Opaque, approved source and its actual evaluated interval. Complete refers to those evaluated records, not retention.</summary>
public readonly record struct EventTrendSource(Guid Scope, EventTrendCoverage Coverage, EventUtcInterval? Evaluated = null, WindowsEventLevels Levels = BoundedEventTrend.AllLevels);
public readonly record struct EventTrendObservation(Guid Scope, WindowsEventRecordFields Fields);
public readonly record struct EventTrendBucket(
    DateTimeOffset StartUtc, DateTimeOffset EndUtc, EventTrendCoverage Coverage,
    int ObservedCount, int? CompleteCount, int? ChangeFromPrevious, IReadOnlyList<int?> ObservedByLevel);
public sealed record EventTrendSeries(Guid Scope, WindowsEventLevels Levels, IReadOnlyList<EventTrendBucket> Buckets);
public readonly record struct EventTrendOverlap(Guid First, Guid Second, int JointlyObservedBuckets, int JointlyActiveBuckets, bool ComparableLevels = true);
public enum EventTrendOutcome { Summarized, InvalidSource, LimitExceeded }
public sealed record EventTrendResult(EventTrendOutcome Outcome, int InvalidObservations,
    int ConflictingIdentities, IReadOnlyList<EventTrendSeries> Sources, IReadOnlyList<EventTrendOverlap> CoObservation);

/// <summary>Calculates aggregate trends and co-observation from already scoped normalized evidence. No channel or payload is read.</summary>
public static class BoundedEventTrend
{
    public const WindowsEventLevels AllLevels = WindowsEventLevels.LogAlways | WindowsEventLevels.Critical |
        WindowsEventLevels.Error | WindowsEventLevels.Warning | WindowsEventLevels.Information | WindowsEventLevels.Verbose;
    public const int MaxSources = 16;
    public const int MaxBuckets = 48;
    public const int MaxObservations = 4096;

    /// <summary>
    /// Buckets are half-open in UTC; a final short bucket is allowed. Only complete consecutive buckets imply
    /// a numeric change. Joint activity is a count of co-observed buckets, not direction, confidence or causality.
    /// </summary>
    public static EventTrendResult Summarize(EventUtcInterval window, TimeSpan bucketLength,
        IReadOnlyList<EventTrendSource> sources, IReadOnlyList<EventTrendObservation> observations)
    {
        ArgumentNullException.ThrowIfNull(sources);
        ArgumentNullException.ThrowIfNull(observations);
        long duration = (window.EndUtc - window.StartUtc).Ticks;
        long width = bucketLength.Ticks;
        if (window.StartUtc == default || duration <= 0 ||
            duration > TimeSpan.FromDays(EventRetentionWindow.MaxDays).Ticks || width <= 0)
            throw new ArgumentOutOfRangeException(nameof(window), "Expected a positive bounded UTC analysis window and bucket length.");
        long bucketCount = 1 + (duration - 1) / width;
        if (sources.Count > MaxSources || observations.Count > MaxObservations || bucketCount > MaxBuckets)
            return Empty(EventTrendOutcome.LimitExceeded);

        var states = new Dictionary<Guid, SourceState>();
        foreach (var source in sources)
        {
            bool readable = source.Coverage is EventTrendCoverage.Complete or EventTrendCoverage.Partial;
            if (source.Scope == Guid.Empty || !Enum.IsDefined(source.Coverage) ||
                source.Levels == 0 || (source.Levels & ~AllLevels) != 0 || readable != source.Evaluated.HasValue ||
                source.Evaluated is { } actual && (actual.StartUtc < window.StartUtc ||
                    actual.EndUtc > window.EndUtc || actual.EndUtc <= actual.StartUtc) ||
                !states.TryAdd(source.Scope, new(source, (int)bucketCount)))
                return Empty(EventTrendOutcome.InvalidSource);
        }

        int invalid = 0;
        var unique = new Dictionary<(Guid Scope, long Record), WindowsEventRecordFields>();
        var conflicts = new HashSet<(Guid Scope, long Record)>();
        foreach (var observation in observations)
        {
            var fields = observation.Fields;
            bool exists = states.TryGetValue(observation.Scope, out var state);
            if (!exists || state!.Source.Evaluated is not { } evaluated ||
                fields.RecordId <= 0 || fields.EventId is < 0 or > ushort.MaxValue || fields.Level > 5 ||
                (state.Source.Levels & (WindowsEventLevels)(1 << fields.Level)) == 0 || fields.Created < evaluated.StartUtc || fields.Created >= evaluated.EndUtc)
            {
                invalid++;
                if (exists) state!.IncompleteEvidence = true;
                continue;
            }

            var key = (observation.Scope, fields.RecordId);
            if (!unique.TryAdd(key, fields) && unique[key] != fields && conflicts.Add(key))
                state.IncompleteEvidence = true;
        }

        foreach (var (key, fields) in unique)
        {
            if (conflicts.Contains(key)) continue;
            int index = (int)((fields.Created - window.StartUtc).Ticks / width);
            states[key.Scope].Counts[index][fields.Level]++;
        }

        var startUtc = window.StartUtc.ToUniversalTime();
        var ordered = states.Values.OrderBy(state => state.Source.Scope).ToArray();
        var series = ordered.Select(state => BuildSeries(state, startUtc, duration, width)).ToArray();
        var overlaps = new List<EventTrendOverlap>();
        for (int first = 0; first < series.Length; first++)
            for (int second = first + 1; second < series.Length; second++)
            {
                if (series[first].Levels != series[second].Levels)
                {
                    overlaps.Add(new(series[first].Scope, series[second].Scope, 0, 0, false));
                    continue;
                }
                int observed = 0, active = 0;
                for (int i = 0; i < bucketCount; i++)
                {
                    if (series[first].Buckets[i].CompleteCount is not { } left ||
                        series[second].Buckets[i].CompleteCount is not { } right) continue;
                    observed++;
                    if (left > 0 && right > 0) active++;
                }
                overlaps.Add(new(series[first].Scope, series[second].Scope, observed, active));
            }

        return new(EventTrendOutcome.Summarized, invalid, conflicts.Count,
            Array.AsReadOnly(series), overlaps.AsReadOnly());
    }

    private static EventTrendSeries BuildSeries(SourceState state, DateTimeOffset start, long duration, long width)
    {
        var buckets = new EventTrendBucket[state.Counts.Length];
        long position = 0;
        int? previous = null;
        for (int i = 0; i < buckets.Length; i++)
        {
            var from = start.AddTicks(position);
            position += Math.Min(width, duration - position);
            var to = start.AddTicks(position);
            var coverage = ClassifyCoverage(state, from, to);
            var counts = state.Counts[i];
            int observed = counts.Sum();
            int? complete = coverage == EventTrendCoverage.Complete ? observed : null;
            var byLevel = counts.Select((count, level) =>
                (coverage is EventTrendCoverage.Complete or EventTrendCoverage.Partial) &&
                (state.Source.Levels & (WindowsEventLevels)(1 << level)) != 0 ? (int?)count : null).ToArray();
            buckets[i] = new(from, to, coverage, observed, complete, complete - previous, Array.AsReadOnly(byLevel));
            previous = complete;
        }
        return new(state.Source.Scope, state.Source.Levels, Array.AsReadOnly(buckets));
    }

    private static EventTrendCoverage ClassifyCoverage(SourceState state, DateTimeOffset from, DateTimeOffset to)
    {
        if (state.Source.Evaluated is not { } actual)
            return state.Source.Coverage;
        if (actual.EndUtc <= from || actual.StartUtc >= to)
            return EventTrendCoverage.Unobserved;
        return state.Source.Coverage == EventTrendCoverage.Complete && !state.IncompleteEvidence &&
            actual.StartUtc <= from && actual.EndUtc >= to ? EventTrendCoverage.Complete : EventTrendCoverage.Partial;
    }

    private static EventTrendResult Empty(EventTrendOutcome reason) => new(reason, 0, 0, [], []);

    private sealed class SourceState(EventTrendSource source, int buckets)
    {
        internal EventTrendSource Source { get; } = source;
        internal bool IncompleteEvidence { get; set; }
        internal int[][] Counts { get; } = Enumerable.Range(0, buckets).Select(_ => new int[6]).ToArray();
    }
}
