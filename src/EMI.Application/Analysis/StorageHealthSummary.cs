using EMI.Domain;

namespace EMI.Application.Analysis;

public readonly record struct StorageHealthCounts(int Healthy, int Warning, int Critical, int Unknown, int Invalid);

public readonly record struct StorageTimingCounts(
    int ObservedVolumes, int ComparablePairs, int SkewedPairs, int UnassessedPairs,
    int VolumesWithStaleEvidence, int VolumesWithMissingEvidence, int VolumesWithInvalidEvidence, bool ValidInput);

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
        var groups = GroupCapacityEvidence(observations);
        if (groups is null)
            return new(0, 0, 0, 0, 1);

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

    /// <summary>
    /// Counts timing states once per volume from one normalized snapshot. Stale, missing, and
    /// invalid evidence counts can overlap; comparison states are mutually exclusive.
    /// </summary>
    public static StorageTimingCounts SummarizeTimed(IReadOnlyList<Observation> observations,
        decimal warningPercent, decimal criticalPercent, DateTimeOffset reference, TimeSpan maximumAge, TimeSpan maximumPairSkew)
    {
        ArgumentNullException.ThrowIfNull(observations);
        _ = StorageCapacityHealth.Classify(null, null, warningPercent, criticalPercent);
        if (reference == default)
            throw new ArgumentOutOfRangeException(nameof(reference));
        if (maximumAge < TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(maximumAge));
        if (maximumPairSkew < TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(maximumPairSkew));

        var groups = GroupCapacityEvidence(observations);
        if (groups is null)
            return default;

        int comparable = 0, skewed = 0, unassessed = 0, stale = 0, missing = 0, invalid = 0;
        foreach (var (entity, evidence) in groups)
        {
            var assessment = StorageObservationAssessment.AssessContemporaneous(entity, evidence, warningPercent,
                criticalPercent, reference, maximumAge, maximumPairSkew);
            switch (assessment.PairTiming)
            {
                case StoragePairTiming.Comparable: comparable++; break;
                case StoragePairTiming.Skewed: skewed++; break;
                default: unassessed++; break;
            }
            if (assessment.Capacity == StorageSampleFreshness.Stale || assessment.Free == StorageSampleFreshness.Stale)
                stale++;
            if (assessment.Capacity == StorageSampleFreshness.Missing || assessment.Free == StorageSampleFreshness.Missing)
                missing++;
            if (assessment.Health.Status == StorageCapacityStatus.InvalidEvidence)
                invalid++;
        }
        return new(groups.Count, comparable, skewed, unassessed, stale, missing, invalid, true);
    }

    private static Dictionary<string, List<Observation>>? GroupCapacityEvidence(IReadOnlyList<Observation> observations)
    {
        if (observations.Count > ObservationLimit)
            return null;

        var groups = new Dictionary<string, List<Observation>>(StringComparer.OrdinalIgnoreCase);
        foreach (Observation observation in observations)
        {
            if (observation.EvidenceType != "Observed" || !IsCapacityField(observation))
                continue;
            if (string.IsNullOrWhiteSpace(observation.Entity))
                return null;
            if (!groups.ContainsKey(observation.Entity))
            {
                if (groups.Count >= EntityLimit)
                    return null;
                groups.Add(observation.Entity, []);
            }
        }

        foreach (Observation observation in observations)
        {
            if (IsCapacityField(observation) && observation.Entity is not null
                && groups.TryGetValue(observation.Entity, out var group))
                group.Add(observation);
        }

        return groups;
    }

    private static bool IsCapacityField(Observation observation) => observation.Field is "capacity" or "free";
}
