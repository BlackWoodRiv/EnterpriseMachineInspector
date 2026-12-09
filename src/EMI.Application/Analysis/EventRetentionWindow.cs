namespace EMI.Application.Analysis;

public enum EventWindowQueryState { Complete, Partial, AccessDenied, Cancelled, Unavailable }

public enum EventRetentionBoundary { Unknown, BeginsAtOrBeforeRequestedStart, TruncatedStart, BeginsAfterRequest }

public readonly record struct EventUtcInterval(DateTimeOffset StartUtc, DateTimeOffset EndUtc);

public sealed record EventRetentionWindowResult(
    string ChannelScopeId, EventWindowQueryState QueryState, EventUtcInterval Requested,
    EventUtcInterval? Actual, DateTimeOffset? EarliestRetainedUtc, EventRetentionBoundary RetentionBoundary);

/// <summary>Normalizes an event-query time contract without reading event channels or messages.</summary>
public static class EventRetentionWindow
{
    public const int MaxDays = 30;

    /// <summary>
    /// Actual is the range evaluated by the query, not inferred from the oldest or newest event.
    /// A known retention start is not evidence that every event in the requested range was returned.
    /// Denied, cancelled and unavailable queries cannot supply an actual window.
    /// </summary>
    public static EventRetentionWindowResult Evaluate(
        string channelScopeId, EventUtcInterval requested, EventWindowQueryState queryState,
        EventUtcInterval? actual = null, DateTimeOffset? earliestRetained = null)
    {
        if (channelScopeId is not { Length: > 0 and <= 48 } || !char.IsAsciiLetterOrDigit(channelScopeId[0]) ||
            !channelScopeId.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
            throw new ArgumentException("Expected a bounded opaque channel scope ID.", nameof(channelScopeId));

        if (requested.StartUtc == default || requested.EndUtc <= requested.StartUtc ||
            requested.EndUtc - requested.StartUtc > TimeSpan.FromDays(MaxDays))
            throw new ArgumentException("A positive bounded requested window is required.", nameof(requested));

        bool queryCanHaveResults = queryState is EventWindowQueryState.Complete or EventWindowQueryState.Partial;
        if (!Enum.IsDefined(queryState) ||
            (!queryCanHaveResults && (actual is not null || earliestRetained is not null)) ||
            (queryState == EventWindowQueryState.Complete && actual != requested))
            throw new ArgumentException("The query state and supplied range disagree.", nameof(queryState));

        if (actual is { } known && (known.StartUtc < requested.StartUtc || known.EndUtc > requested.EndUtc ||
            known.EndUtc < known.StartUtc))
            throw new ArgumentException("The actual range must lie within the requested range.", nameof(actual));

        if (earliestRetained == default(DateTimeOffset))
            throw new ArgumentException("A retention timestamp cannot be an uninitialized instant.", nameof(earliestRetained));

        var boundary = earliestRetained is not { } earliest ? EventRetentionBoundary.Unknown :
            earliest <= requested.StartUtc ? EventRetentionBoundary.BeginsAtOrBeforeRequestedStart :
            earliest < requested.EndUtc ? EventRetentionBoundary.TruncatedStart : EventRetentionBoundary.BeginsAfterRequest;
        return new(channelScopeId, queryState, Utc(requested), actual is { } range ? Utc(range) : null,
            earliestRetained?.ToUniversalTime(), boundary);
    }

    /// <summary>
    /// Projects bounded reader outcomes for reporting. Exhaustion establishes execution of the predicate,
    /// not retention completeness. A capped read cannot infer its evaluated range from returned timestamps.
    /// Supplied retention metadata must be independently authorized and sampled for the same scope.
    /// </summary>
    public static EventRetentionWindowResult FromBoundedRead(
        string channelScopeId, EventUtcInterval requested, WindowsEventReadResult read,
        DateTimeOffset? earliestRetained = null)
    {
        ArgumentNullException.ThrowIfNull(read);
        return read.Outcome switch
        {
            WindowsEventReadOutcome.SourceExhausted => Evaluate(channelScopeId, requested,
                EventWindowQueryState.Complete, requested, earliestRetained),
            WindowsEventReadOutcome.RecordLimitReached => Evaluate(channelScopeId, requested,
                EventWindowQueryState.Partial, earliestRetained: earliestRetained),
            WindowsEventReadOutcome.InvalidRecord => Evaluate(channelScopeId, requested, EventWindowQueryState.Partial),
            WindowsEventReadOutcome.AccessDenied => Evaluate(channelScopeId, requested, EventWindowQueryState.AccessDenied),
            WindowsEventReadOutcome.SourceUnavailable => Evaluate(channelScopeId, requested, EventWindowQueryState.Unavailable),
            _ => throw new ArgumentOutOfRangeException(nameof(read))
        };
    }

    private static EventUtcInterval Utc(EventUtcInterval interval) =>
        new(interval.StartUtc.ToUniversalTime(), interval.EndUtc.ToUniversalTime());
}
