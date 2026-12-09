using EMI.Domain;

namespace EMI.Application.Analysis;

public static class MemoryCapacityHealth
{
    private const int ObservationLimit = 4096;
    private const string UsableField = "usablePhysical";
    private const string AvailableField = "availablePhysical";

    /// <summary>
    /// Assesses normalized module 03 memory measurements from one hardware snapshot.
    /// Installed capacity is not the denominator; only the matching OS-usable measurement is.
    /// </summary>
    public static StorageCapacityAssessment Assess(
        IReadOnlyList<Observation> observations, decimal warningPercent, decimal criticalPercent)
    {
        ArgumentNullException.ThrowIfNull(observations);
        var unknown = StorageCapacityHealth.Classify(null, null, warningPercent, criticalPercent);
        var invalid = new StorageCapacityAssessment(StorageCapacityStatus.InvalidEvidence, null);
        if (observations.Count > ObservationLimit)
            return invalid;

        Observation? usable = null, available = null;
        foreach (Observation observation in observations)
        {
            if (observation.Entity != "memory" || observation.Field is not (UsableField or AvailableField))
                continue;
            ref var evidence = ref (observation.Field == UsableField ? ref usable : ref available);
            if (evidence is not null || !HasValidMetadata(observation))
                return invalid;
            evidence = observation;
        }

        if (usable?.Value is ulong total && total == 0)
            return invalid;
        if (usable?.Value is not ulong usableBytes || available?.Value is not ulong availableBytes)
            return unknown;
        if (usable.ObservedAtUtc != available.ObservedAtUtc || availableBytes > usableBytes)
            return invalid;

        // The provider exposes unsigned counters. Decimal preserves that range and avoids integer overflow.
        decimal percent = availableBytes * 100m / usableBytes;
        var status = percent <= criticalPercent ? StorageCapacityStatus.Critical
            : percent <= warningPercent ? StorageCapacityStatus.Warning
            : StorageCapacityStatus.Healthy;
        return new(status, percent);
    }

    private static bool HasValidMetadata(Observation observation) =>
        observation.Source == "GlobalMemoryStatusEx" && observation.Unit == "bytes"
        && observation.EvidenceType == "Observed" && observation.ObservedAtUtc != default
        && (observation.ValueStatus switch
        {
            "Present" => observation.Value is ulong,
            "NotAccessible" or "NotCollected" or "Missing" or "Unresolved" or "Unavailable"
                or "AccessDenied" or "Denied" or "NotApplicable" => observation.Value is null,
            _ => false
        });
}
