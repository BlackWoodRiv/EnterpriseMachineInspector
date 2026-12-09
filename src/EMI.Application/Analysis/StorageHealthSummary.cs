using EMI.Domain;

namespace EMI.Application.Analysis;

public readonly record struct StorageHealthCounts(int Healthy, int Warning, int Critical, int Unknown, int Invalid);

public static class StorageHealthSummary
{
    private const int ObservationLimit = 4096;
    private const int EntityLimit = 256;

    /// <summary>
    /// Counts observed volume assessments from normalized module 04 evidence, without retaining identities.
    /// If either input limit is exceeded or a candidate identity is blank, returns one invalid-input marker
    /// with all other counts zero rather than reporting partial totals.
    /// </summary>
    public static StorageHealthCounts Summarize(
        IReadOnlyList<Observation> observations, decimal warningPercent, decimal criticalPercent)
    {
        ArgumentNullException.ThrowIfNull(observations);
        _ = StorageCapacityHealth.Classify(null, null, warningPercent, criticalPercent);
        if (observations.Count > ObservationLimit)
            return new(0, 0, 0, 0, 1);

        var groups = new Dictionary<string, List<Observation>>(StringComparer.OrdinalIgnoreCase);
        foreach (Observation observation in observations)
        {
            if (observation.EvidenceType != "Observed" || !IsCapacityField(observation))
                continue;
            if (string.IsNullOrWhiteSpace(observation.Entity))
                return new(0, 0, 0, 0, 1);
            if (!groups.ContainsKey(observation.Entity))
            {
                if (groups.Count >= EntityLimit)
                    return new(0, 0, 0, 0, 1);
                groups.Add(observation.Entity, []);
            }
        }

        foreach (Observation observation in observations)
        {
            if (IsCapacityField(observation) && observation.Entity is not null
                && groups.TryGetValue(observation.Entity, out var group))
                group.Add(observation);
        }

        int healthy = 0, warning = 0, critical = 0, unknown = 0, invalid = 0;
        foreach (var (entity, evidence) in groups)
        {
            switch (StorageObservationAssessment.Assess(entity, evidence, warningPercent, criticalPercent).Status)
            {
                case StorageCapacityStatus.Healthy: healthy++; break;
                case StorageCapacityStatus.Warning: warning++; break;
                case StorageCapacityStatus.Critical: critical++; break;
                case StorageCapacityStatus.Unknown: unknown++; break;
                default: invalid++; break;
            }
        }
        return new(healthy, warning, critical, unknown, invalid);
    }

    private static bool IsCapacityField(Observation observation) => observation.Field is "capacity" or "free";
}
