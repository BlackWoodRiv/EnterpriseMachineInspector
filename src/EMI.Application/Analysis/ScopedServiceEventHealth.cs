using EMI.Domain;

namespace EMI.Application.Analysis;

public enum ScopedServiceEventState { Indeterminate, IndicatorsObserved, NoIndicatorsInScopedWindow }

public sealed record ScopedServiceEventHealthResult(
    ScopedServiceEventState State, bool ServiceCoverageComplete, bool EventCoverageComplete,
    int? RunningServices, int? NonRunningServices, int? UncertainServices,
    int? CriticalOrErrorSourceBuckets, int? ComparableTrendSteps, int? IncreasedCriticalOrErrorSteps,
    bool BothServiceAndEventIndicators);

/// <summary>Combines scoped service evidence and critical/error trends without identifying sources or inferring causation.</summary>
public static class ScopedServiceEventHealth
{
    private const WindowsEventLevels ConcernLevels = WindowsEventLevels.Critical | WindowsEventLevels.Error;

    public static ScopedServiceEventHealthResult Assess(
        EventUtcInterval requestedWindow, TimeSpan bucketLength, IReadOnlyList<string> requiredServices,
        IReadOnlyList<Observation>? scopedServiceObservations, IReadOnlyList<EventTrendSource> requestedEventSources,
        IReadOnlyList<EventTrendObservation> scopedEventObservations)
    {
        ArgumentNullException.ThrowIfNull(requiredServices);
        ArgumentNullException.ThrowIfNull(requestedEventSources);
        ArgumentNullException.ThrowIfNull(scopedEventObservations);
        if (requiredServices.Count > RequiredServiceHealth.MaximumRequiredServices ||
            scopedServiceObservations?.Count > RequiredServiceHealth.MaximumObservations)
            throw new ArgumentOutOfRangeException(nameof(scopedServiceObservations), "Service evidence exceeds the scoped budget.");

        // The Event Trend primitive validates the requested UTC window, bucket and row limits and
        // rejects invalid scope identities. Services use the same half-open window.
        var events = BoundedEventTrend.Summarize(requestedWindow, bucketLength, requestedEventSources, scopedEventObservations);
        RequiredServiceHealthResult? services = null;
        if (requiredServices.Count > 0)
        {
            var within = scopedServiceObservations?.Where(row => row.ObservedAtUtc >= requestedWindow.StartUtc &&
                row.ObservedAtUtc < requestedWindow.EndUtc).ToArray() ?? [];
            var normalized = RequiredServiceHealth.Evaluate(requiredServices, within);
            if (scopedServiceObservations is not null)
                services = normalized;
        }

        bool serviceComplete = services is { Uncertain: 0 };
        bool eventComplete = events is { Outcome: EventTrendOutcome.Summarized, InvalidObservations: 0, ConflictingIdentities: 0 } &&
            events.Sources.Count > 0;
        int? adverseBuckets = null, comparable = null, increased = null;
        foreach (var source in events.Sources)
        {
            bool completeLevels = (source.Levels & ConcernLevels) == ConcernLevels;
            if (!completeLevels)
                eventComplete = false;
            int? previous = null;
            foreach (var bucket in source.Buckets)
            {
                if (bucket.Coverage != EventTrendCoverage.Complete)
                    eventComplete = false;
                int? critical = bucket.ObservedByLevel[1], error = bucket.ObservedByLevel[2];
                int concernCount = critical.GetValueOrDefault() + error.GetValueOrDefault();

                // Known positive evidence survives partial coverage. A zero is usable only when both
                // levels were sampled completely for this bucket.
                if (concernCount > 0)
                    adverseBuckets = adverseBuckets.GetValueOrDefault() + 1;
                else if (completeLevels && bucket.Coverage == EventTrendCoverage.Complete)
                    adverseBuckets ??= 0;

                if (completeLevels && bucket.Coverage == EventTrendCoverage.Complete)
                {
                    if (previous is { } known)
                    {
                        comparable = comparable.GetValueOrDefault() + 1;
                        increased = increased.GetValueOrDefault() + (concernCount > known ? 1 : 0);
                    }
                    previous = concernCount;
                }
                else
                    previous = null;
            }
        }

        // A zero in a complete subwindow does not establish zero over all requested scopes.
        if (!eventComplete && adverseBuckets == 0)
            adverseBuckets = null;
        bool serviceIndicator = services?.NotRunning > 0;
        bool eventIndicator = adverseBuckets > 0;
        var state = serviceIndicator || eventIndicator ? ScopedServiceEventState.IndicatorsObserved :
            serviceComplete && eventComplete ? ScopedServiceEventState.NoIndicatorsInScopedWindow : ScopedServiceEventState.Indeterminate;
        return new(state, serviceComplete, eventComplete, services?.Running, services?.NotRunning, services?.Uncertain,
            adverseBuckets, comparable, increased, serviceIndicator && eventIndicator);
    }

    /// <summary>Projects aggregate health evidence into the normal report contract without exposing scope identities.</summary>
    public static Collection Project(ScopedServiceEventHealthResult result, DateTimeOffset projectedAt)
    {
        ArgumentNullException.ThrowIfNull(result);
        var at = projectedAt.ToUniversalTime();
        const string entity = "systemHealth.serviceEvent", source = "Scoped service observations and event-trend aggregates";
        Observation Field(string field, object? value, string? unit = null) =>
            new(entity, field, value, source, at, unit, value is null ? "Unresolved" : "Present", "Inferred");

        return new(result.ServiceCoverageComplete && result.EventCoverageComplete ? RunStatus.Success : RunStatus.Partial,
            "Scoped service and event indicators only; co-occurrence does not establish causation or overall system health.",
            Array.AsReadOnly(new[]
            {
                Field("indicatorState", result.State.ToString()),
                Field("serviceCoverageComplete", result.ServiceCoverageComplete),
                Field("eventCoverageComplete", result.EventCoverageComplete),
                Field("runningServices", result.RunningServices, "count"),
                Field("nonRunningServices", result.NonRunningServices, "count"),
                Field("uncertainServices", result.UncertainServices, "count"),
                Field("criticalOrErrorSourceBuckets", result.CriticalOrErrorSourceBuckets, "count"),
                Field("comparableTrendSteps", result.ComparableTrendSteps, "count"),
                Field("increasedCriticalOrErrorSteps", result.IncreasedCriticalOrErrorSteps, "count"),
                Field("bothServiceAndEventIndicators", result.BothServiceAndEventIndicators)
            }));
    }
}
