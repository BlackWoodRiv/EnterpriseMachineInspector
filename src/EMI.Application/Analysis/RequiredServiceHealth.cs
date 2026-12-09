using EMI.Domain;

namespace EMI.Application.Analysis;

/// <summary>Aggregate observed state of an explicitly required service set, not overall application availability.</summary>
public enum RequiredServiceSetState
{
    AllRunning,
    NotAllRunning,
    Indeterminate,
}

public sealed record RequiredServiceHealthResult(
    RequiredServiceSetState State, int Running, int NotRunning, int Uncertain);

public static class RequiredServiceHealth
{
    public const int MaximumRequiredServices = 128;
    public const int MaximumObservations = 16_384;
    private const int MaximumServiceNameLength = 256;

    /// <summary>
    /// Evaluates a nonempty case-insensitively unique set of explicitly expected-running services.
    /// The caller supplies already normalized observations for the intended snapshot.
    /// A known non-running service disproves the all-running condition even if other evidence is uncertain.
    /// Grouping relevant observations once bounds work to the supplied service and observation counts.
    /// The result contains counts only and never discloses service identities.
    /// </summary>
    public static RequiredServiceHealthResult Evaluate(
        IReadOnlyList<string> requiredServices, IReadOnlyList<Observation> observations)
    {
        ArgumentNullException.ThrowIfNull(requiredServices);
        ArgumentNullException.ThrowIfNull(observations);
        if (requiredServices.Count is < 1 or > MaximumRequiredServices)
            throw new ArgumentOutOfRangeException(nameof(requiredServices));
        if (observations.Count > MaximumObservations)
            throw new ArgumentOutOfRangeException(nameof(observations));

        var groups = new Dictionary<string, List<Observation>>(StringComparer.OrdinalIgnoreCase);
        foreach (string name in requiredServices)
        {
            if (string.IsNullOrWhiteSpace(name) || name.Length > MaximumServiceNameLength ||
                !groups.TryAdd(name, []))
                throw new ArgumentException("Expected unique, nonempty required service names.", nameof(requiredServices));
        }

        foreach (Observation observation in observations)
        {
            if (observation.Field == "state" && observation.EvidenceType == "Observed" &&
                observation.Entity is not null && groups.TryGetValue(observation.Entity, out var group))
                group.Add(observation);
        }

        int running = 0, notRunning = 0, uncertain = 0;
        foreach (var (name, group) in groups)
        {
            switch (ServiceHealthEvidence.EvaluateExpectedRunning(name, group))
            {
                case ExpectedServiceState.Running:
                    running++;
                    break;
                case ExpectedServiceState.Stopped or ExpectedServiceState.Paused:
                    notRunning++;
                    break;
                default:
                    uncertain++;
                    break;
            }
        }

        RequiredServiceSetState state = notRunning > 0 ? RequiredServiceSetState.NotAllRunning :
            uncertain > 0 ? RequiredServiceSetState.Indeterminate : RequiredServiceSetState.AllRunning;
        return new(state, running, notRunning, uncertain);
    }
}
