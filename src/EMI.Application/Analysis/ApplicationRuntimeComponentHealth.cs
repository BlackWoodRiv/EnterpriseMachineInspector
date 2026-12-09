namespace EMI.Application.Analysis;

public enum ApplicationRuntimeKind { Site, Pool, Service, Process }
public enum ApplicationRuntimeState { Unknown, ObservedRunning, ObservedStopped, Transitional, Unavailable }

public readonly record struct RequiredRuntimeComponent(Guid Key, ApplicationRuntimeKind Kind);
public readonly record struct ApplicationRuntimeObservation(Guid Key, ApplicationRuntimeKind Kind, ApplicationRuntimeState State);
public readonly record struct RuntimeKindReadiness(ApplicationRuntimeKind Kind, ApplicationHealthReadinessResult Readiness);
public sealed record ApplicationRuntimeHealthResult(
    ApplicationHealthReadinessResult Readiness, IReadOnlyList<RuntimeKindReadiness> ByKind, int WrongKindRows);

/// <summary>Derives expected-running readiness from normalized observations, not endpoint availability.</summary>
public static class ApplicationRuntimeComponentHealth
{
    public static ApplicationRuntimeHealthResult Evaluate(
        IReadOnlyList<RequiredRuntimeComponent> required, IReadOnlyList<ApplicationRuntimeObservation> observations)
    {
        ArgumentNullException.ThrowIfNull(required);
        ArgumentNullException.ThrowIfNull(observations);
        if (required.Count > ApplicationHealthReadiness.MaximumRequiredComponents ||
            observations.Count > ApplicationHealthReadiness.MaximumEvidenceRows)
            return Empty(ApplicationReadinessState.LimitExceeded);
        if (required.Count == 0)
            return Empty(ApplicationReadinessState.InvalidScope);

        var kinds = new Dictionary<Guid, ApplicationRuntimeKind>();
        foreach (var component in required)
        {
            if (component.Key == Guid.Empty || !Enum.IsDefined(component.Kind) ||
                !kinds.TryAdd(component.Key, component.Kind))
                return Empty(ApplicationReadinessState.InvalidScope);
        }

        var rows = new List<RequiredComponentHealthEvidence?>();
        int wrongKind = 0;
        foreach (var observation in observations)
        {
            bool validKind = Enum.IsDefined(observation.Kind);
            if (validKind && kinds.TryGetValue(observation.Key, out var requiredKind) && observation.Kind != requiredKind)
            {
                wrongKind++;
                continue;
            }

            var outcome = validKind ? observation.State switch
            {
                ApplicationRuntimeState.ObservedRunning => RequiredComponentOutcome.Passed,
                ApplicationRuntimeState.ObservedStopped => RequiredComponentOutcome.Failed,
                ApplicationRuntimeState.Transitional => RequiredComponentOutcome.Incomplete,
                ApplicationRuntimeState.Unknown or ApplicationRuntimeState.Unavailable => RequiredComponentOutcome.Unknown,
                _ => (RequiredComponentOutcome)(-1)
            } : (RequiredComponentOutcome)(-1);
            rows.Add(new RequiredComponentHealthEvidence(observation.Key, outcome));
        }

        var byKind = required.GroupBy(component => component.Kind).OrderBy(group => group.Key).Select(group =>
        {
            var keys = group.Select(component => component.Key).ToArray();
            var included = keys.ToHashSet();
            var matching = rows.Where(row => included.Contains(row!.ComponentKey)).ToArray();
            return new RuntimeKindReadiness(group.Key, ApplicationHealthReadiness.Evaluate(keys, matching));
        }).ToArray();
        return new(ApplicationHealthReadiness.Evaluate(kinds.Keys.ToArray(), rows), Array.AsReadOnly(byKind), wrongKind);
    }

    private static ApplicationRuntimeHealthResult Empty(ApplicationReadinessState state) =>
        new(default(ApplicationHealthReadinessResult) with { State = state }, [], 0);
}
