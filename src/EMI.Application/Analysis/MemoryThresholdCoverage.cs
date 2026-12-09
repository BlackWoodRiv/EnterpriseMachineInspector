namespace EMI.Application.Analysis;

public enum MemoryThresholdCoverageState { Complete, Partial, NoKnownEvidence, LimitExceeded }

public readonly record struct MemoryBreachInterval(int Confirmed, int MaximumPossible);

public readonly record struct MemoryThresholdCoverageResult(
    MemoryThresholdCoverageState State, int Healthy, int Warning, int Critical, int Unknown, int InvalidEvidence,
    MemoryBreachInterval? WarningOrCriticalBreaches, MemoryBreachInterval? CriticalBreaches);

/// <summary>Summarizes supplied memory assessments without retaining observations or percentages.</summary>
public static class MemoryThresholdCoverage
{
    public const int MaximumAssessments = 128;

    /// <summary>
    /// Accepts independent assessments normalized under the same caller policy. The lower bound
    /// counts confirmed breaches; the upper bound also includes every unknown or invalid assessment.
    /// These are evidence bounds over the supplied set, not statistical confidence intervals or fleet health.
    /// </summary>
    public static MemoryThresholdCoverageResult Summarize(IEnumerable<StorageCapacityAssessment> assessments)
    {
        ArgumentNullException.ThrowIfNull(assessments);

        int seen = 0, healthy = 0, warning = 0, critical = 0, unknown = 0, invalid = 0;
        foreach (var assessment in assessments)
        {
            if (++seen > MaximumAssessments)
                return new(MemoryThresholdCoverageState.LimitExceeded, 0, 0, 0, 0, 0, null, null);

            switch (assessment)
            {
                case { Status: StorageCapacityStatus.Healthy, FreePercent: >= 0 and <= 100 }: healthy++; break;
                case { Status: StorageCapacityStatus.Warning, FreePercent: >= 0 and <= 100 }: warning++; break;
                case { Status: StorageCapacityStatus.Critical, FreePercent: >= 0 and <= 100 }: critical++; break;
                case { Status: StorageCapacityStatus.Unknown, FreePercent: null }: unknown++; break;
                default: invalid++; break;
            }
        }

        if (seen == 0)
            return new(MemoryThresholdCoverageState.NoKnownEvidence, 0, 0, 0, 0, 0, null, null);

        int uncertain = unknown + invalid;
        var state = uncertain == 0 ? MemoryThresholdCoverageState.Complete
            : uncertain == seen ? MemoryThresholdCoverageState.NoKnownEvidence
            : MemoryThresholdCoverageState.Partial;
        int confirmed = warning + critical;
        return new(state, healthy, warning, critical, unknown, invalid,
            new(confirmed, confirmed + uncertain), new(critical, critical + uncertain));
    }
}
