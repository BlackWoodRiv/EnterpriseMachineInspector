namespace EMI.Application.Analysis;

public enum StorageCapacityStatus
{
    Unknown,
    InvalidEvidence,
    Healthy,
    Warning,
    Critical
}

public readonly record struct StorageCapacityAssessment(StorageCapacityStatus Status, decimal? FreePercent);

public static class StorageCapacityHealth
{
    /// <summary>
    /// Classifies normalized byte counts using inclusive free-space thresholds.
    /// </summary>
    /// <param name="totalBytes">Positive total capacity, or null when unavailable.</param>
    /// <param name="freeBytes">Free capacity from the same observation, or null when unavailable.</param>
    /// <param name="warningPercent">Warning threshold from 0 to 100, strictly above the critical threshold.</param>
    /// <param name="criticalPercent">Critical threshold from 0 to 100.</param>
    /// <exception cref="ArgumentOutOfRangeException">A threshold is outside the allowed range.</exception>
    /// <exception cref="ArgumentException">The critical threshold is not below the warning threshold.</exception>
    public static StorageCapacityAssessment Classify(
        long? totalBytes, long? freeBytes, decimal warningPercent, decimal criticalPercent)
    {
        if (warningPercent is < 0 or > 100)
            throw new ArgumentOutOfRangeException(nameof(warningPercent));
        if (criticalPercent is < 0 or > 100)
            throw new ArgumentOutOfRangeException(nameof(criticalPercent));
        if (criticalPercent >= warningPercent)
            throw new ArgumentException("The critical threshold must be below the warning threshold.",
                nameof(criticalPercent));

        if (totalBytes is <= 0 || freeBytes is < 0)
            return new(StorageCapacityStatus.InvalidEvidence, null);
        if (totalBytes is not { } total || freeBytes is not { } free)
            return new(StorageCapacityStatus.Unknown, null);
        if (free > total)
            return new(StorageCapacityStatus.InvalidEvidence, null);

        decimal percent = free * 100m / total;
        var status = percent <= criticalPercent ? StorageCapacityStatus.Critical
            : percent <= warningPercent ? StorageCapacityStatus.Warning
            : StorageCapacityStatus.Healthy;
        return new(status, percent);
    }
}
