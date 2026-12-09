using EMI.Domain;

namespace EMI.Application.Analysis;

/// <summary>Counts per-snapshot memory evidence outcomes without retaining identities or measurements.</summary>
public sealed record MemoryHealthSummary(
    int Healthy, int Warning, int Critical, int Unknown, int InvalidEvidence)
{
    public const int MaximumSnapshots = 128;

    public int Assessed => Healthy + Warning + Critical;
    public int Supplied => Assessed + Unknown + InvalidEvidence;

    /// <summary>
    /// Assesses each explicitly supplied, normalized module 03 snapshot separately using
    /// inclusive available-memory thresholds. The underlying assessor limits observations per
    /// snapshot. No observations are combined across snapshots and no common machine or
    /// sequence of snapshots is assumed. The result is not a fleet health verdict.
    /// </summary>
    public static MemoryHealthSummary Summarize(
        IReadOnlyList<IReadOnlyList<Observation>> snapshots, decimal warningPercent, decimal criticalPercent)
    {
        ArgumentNullException.ThrowIfNull(snapshots);
        if (snapshots.Count > MaximumSnapshots)
            throw new ArgumentOutOfRangeException(nameof(snapshots));

        // Validate thresholds even when there are no snapshots.
        _ = StorageCapacityHealth.Classify(null, null, warningPercent, criticalPercent);

        int healthy = 0, warning = 0, critical = 0, unknown = 0, invalid = 0;
        foreach (var observations in snapshots)
        {
            if (observations is null)
            {
                invalid++;
                continue;
            }

            switch (MemoryCapacityHealth.Assess(observations, warningPercent, criticalPercent).Status)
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
}
