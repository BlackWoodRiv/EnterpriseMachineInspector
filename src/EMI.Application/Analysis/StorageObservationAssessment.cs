using EMI.Domain;

namespace EMI.Application.Analysis;

public static class StorageObservationAssessment
{
    private const string CapacityField = "capacity";
    private const string FreeField = "free";
    private const string DriveInfoSource = "System.IO.DriveInfo";

    /// <summary>
    /// Evaluates normalized module 04 observations for one volume from one snapshot.
    /// The caller selects the snapshot and volume; the assessment does not retain its identifier.
    /// </summary>
    public static StorageCapacityAssessment Assess(
        string volume, IReadOnlyList<Observation> observations, decimal warningPercent, decimal criticalPercent)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(volume);
        ArgumentNullException.ThrowIfNull(observations);

        bool sawCapacity = false, sawFree = false, invalid = false;
        long? capacity = null, free = null;
        foreach (Observation observation in observations)
        {
            if (!string.Equals(observation.Entity, volume, StringComparison.OrdinalIgnoreCase)
                || observation.Field is not (CapacityField or FreeField))
                continue;

            if (observation.Field == CapacityField)
                ReadBytes(observation, ref sawCapacity, ref capacity);
            else
                ReadBytes(observation, ref sawFree, ref free);
        }

        var assessment = StorageCapacityHealth.Classify(capacity, free, warningPercent, criticalPercent);
        return invalid ? new(StorageCapacityStatus.InvalidEvidence, null) : assessment;

        void ReadBytes(Observation evidence, ref bool seen, ref long? bytes)
        {
            if (seen || evidence.Source != DriveInfoSource || evidence.Unit != "bytes"
                || evidence.EvidenceType != "Observed" || evidence.ObservedAtUtc == default)
            {
                invalid = true;
                return;
            }

            seen = true;
            if (evidence is { ValueStatus: "Present", Value: long count })
            {
                bytes = count;
                return;
            }

            if (evidence.Value is not null
                || evidence.ValueStatus is not ("NotAccessible" or "NotCollected" or "Missing" or "Unresolved"
                    or "Unavailable" or "AccessDenied" or "Denied" or "NotApplicable"))
                invalid = true;
        }
    }
}
