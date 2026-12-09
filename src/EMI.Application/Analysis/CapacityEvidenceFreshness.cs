using EMI.Domain;

namespace EMI.Application.Analysis;

/// <summary>Counts candidate observations, not distinct disks or machines.</summary>
public readonly record struct CapacityFreshnessCounts(int Fresh, int Stale, int Future, int Missing, int Invalid)
{
    public int CandidateCount => Fresh + Stale + Future + Missing + Invalid;
}

public readonly record struct CapacityFreshnessResult(
    CapacityFreshnessCounts FixedVolume, CapacityFreshnessCounts Memory, bool LimitExceeded);

public static class CapacityEvidenceFreshness
{
    public const int MaximumObservations = 4096;

    /// <summary>
    /// Classifies only supplied normalized module 04 fixed-volume and module 03 memory capacity
    /// observations against a caller-supplied UTC instant. A measurement exactly as old as the
    /// allowed age is fresh; an unavailable measurement is missing, not fresh or stale.
    /// No candidate rows means no evidence was supplied. The result retains no identifiers or measurements.
    /// </summary>
    public static CapacityFreshnessResult Assess(
        IReadOnlyList<Observation> fixedVolumeObservations,
        IReadOnlyList<Observation> memoryObservations,
        DateTimeOffset asOfUtc,
        TimeSpan maximumAge)
    {
        ArgumentNullException.ThrowIfNull(fixedVolumeObservations);
        ArgumentNullException.ThrowIfNull(memoryObservations);
        if (asOfUtc == default || asOfUtc.Offset != TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(asOfUtc), "Supply a non-default UTC instant.");
        if (maximumAge < TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(maximumAge));

        if ((long)fixedVolumeObservations.Count + memoryObservations.Count > MaximumObservations)
            return new(default, default, LimitExceeded: true);

        return new(
            Count(fixedVolumeObservations, isMemory: false, asOfUtc, maximumAge),
            Count(memoryObservations, isMemory: true, asOfUtc, maximumAge),
            LimitExceeded: false);
    }

    private static CapacityFreshnessCounts Count(
        IReadOnlyList<Observation> observations, bool isMemory, DateTimeOffset asOfUtc, TimeSpan maximumAge)
    {
        int fresh = 0, stale = 0, future = 0, missing = 0, invalid = 0;
        foreach (Observation observation in observations)
        {
            string? expectedSource = isMemory
                ? observation.Entity == "memory" ? observation.Field switch
                {
                    "installedPhysical" => "GetPhysicallyInstalledSystemMemory",
                    "usablePhysical" or "availablePhysical" => "GlobalMemoryStatusEx",
                    _ => null,
                } : null
                : observation.Field is "capacity" or "free" or "availableToCaller" ? "System.IO.DriveInfo" : null;

            if (expectedSource is null)
                continue;
            if (observation.Source != expectedSource || observation.Unit != "bytes" ||
                observation.EvidenceType != "Observed" || observation.ObservedAtUtc == default ||
                string.IsNullOrWhiteSpace(observation.Entity))
            {
                invalid++;
                continue;
            }

            if (observation is { Value: null, ValueStatus: "NotAccessible" or "NotCollected" or "Missing" or "Unresolved"
                    or "Unavailable" or "AccessDenied" or "Denied" or "NotApplicable" })
            {
                missing++;
                continue;
            }

            if (observation.ValueStatus != "Present" || !IsCapacityValue(observation, isMemory))
                invalid++;
            else if (observation.ObservedAtUtc > asOfUtc)
                future++;
            else if (asOfUtc - observation.ObservedAtUtc > maximumAge)
                stale++;
            else
                fresh++;
        }
        return new(fresh, stale, future, missing, invalid);
    }

    private static bool IsCapacityValue(Observation observation, bool isMemory)
    {
        if (isMemory)
            return observation.Value is ulong count &&
                (observation.Field == "availablePhysical" || count > 0);
        return observation.Value is long bytes &&
            (observation.Field == "capacity" ? bytes > 0 : bytes >= 0);
    }
}
