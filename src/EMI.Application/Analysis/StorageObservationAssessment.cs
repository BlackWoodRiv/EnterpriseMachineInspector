using EMI.Domain;

namespace EMI.Application.Analysis;

public enum StorageSampleFreshness { Missing, Fresh, Stale, Invalid }

public enum StoragePairTiming { Unassessed, Comparable, Skewed }

public readonly record struct StorageFreshnessAssessment(
    StorageSampleFreshness Capacity, StorageSampleFreshness Free, StorageCapacityAssessment Health)
{
    public StoragePairTiming PairTiming { get; init; }
}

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
        => AssessCore(volume, observations, warningPercent, criticalPercent, null, default).Health;

    /// <summary>
    /// Separates a missing value from an older valid value. The caller supplies the reference instant
    /// and maximum age; a sample from the future is invalid. No health verdict uses a stale value.
    /// </summary>
    public static StorageFreshnessAssessment AssessFreshness(
        string volume, IReadOnlyList<Observation> observations, decimal warningPercent, decimal criticalPercent,
        DateTimeOffset reference, TimeSpan maximumAge)
    {
        if (reference == default)
            throw new ArgumentOutOfRangeException(nameof(reference));
        if (maximumAge < TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(maximumAge));
        return AssessCore(volume, observations, warningPercent, criticalPercent, reference, maximumAge);
    }

    /// <summary>
    /// Requires two individually fresh observations with no more than the allowed instant
    /// separation. Beyond that limit, no combined health verdict is made from the pair.
    /// </summary>
    public static StorageFreshnessAssessment AssessContemporaneous(
        string volume, IReadOnlyList<Observation> observations, decimal warningPercent, decimal criticalPercent,
        DateTimeOffset reference, TimeSpan maximumAge, TimeSpan maximumPairSkew)
    {
        if (reference == default)
            throw new ArgumentOutOfRangeException(nameof(reference));
        if (maximumAge < TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(maximumAge));
        if (maximumPairSkew < TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(maximumPairSkew));
        return AssessCore(volume, observations, warningPercent, criticalPercent, reference, maximumAge, maximumPairSkew);
    }

    private static StorageFreshnessAssessment AssessCore(
        string volume, IReadOnlyList<Observation> observations, decimal warningPercent, decimal criticalPercent,
        DateTimeOffset? reference, TimeSpan maximumAge, TimeSpan? maximumPairSkew = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(volume);
        ArgumentNullException.ThrowIfNull(observations);

        bool sawCapacity = false, sawFree = false;
        var capacityState = StorageSampleFreshness.Missing;
        var freeState = StorageSampleFreshness.Missing;
        long? capacity = null, free = null;
        DateTimeOffset capacityAt = default, freeAt = default;
        foreach (Observation observation in observations)
        {
            if (!string.Equals(observation.Entity, volume, StringComparison.OrdinalIgnoreCase)
                || observation.Field is not (CapacityField or FreeField))
                continue;

            if (observation.Field == CapacityField)
                ReadBytes(observation, ref sawCapacity, ref capacity, ref capacityState, ref capacityAt);
            else
                ReadBytes(observation, ref sawFree, ref free, ref freeState, ref freeAt);
        }

        var assessment = StorageCapacityHealth.Classify(capacity, free, warningPercent, criticalPercent);
        if (capacityState == StorageSampleFreshness.Invalid || freeState == StorageSampleFreshness.Invalid)
            assessment = new(StorageCapacityStatus.InvalidEvidence, null);
        else if (capacityState == StorageSampleFreshness.Stale || freeState == StorageSampleFreshness.Stale)
            // Individual impossible values remain invalid; stale values cannot establish a relationship.
            assessment = new(capacity is <= 0 || free is < 0
                ? StorageCapacityStatus.InvalidEvidence : StorageCapacityStatus.Unknown, null);
        var timing = StoragePairTiming.Unassessed;
        if (maximumPairSkew is TimeSpan limit &&
            capacityState == StorageSampleFreshness.Fresh && freeState == StorageSampleFreshness.Fresh)
        {
            timing = (capacityAt - freeAt).Duration() > limit ? StoragePairTiming.Skewed : StoragePairTiming.Comparable;
            if (timing == StoragePairTiming.Skewed)
                assessment = new(capacity is <= 0 || free is < 0
                    ? StorageCapacityStatus.InvalidEvidence : StorageCapacityStatus.Unknown, null);
        }
        return new(capacityState, freeState, assessment) { PairTiming = timing };

        void ReadBytes(Observation evidence, ref bool seen, ref long? bytes, ref StorageSampleFreshness state,
            ref DateTimeOffset observedAt)
        {
            if (seen || evidence.Source != DriveInfoSource || evidence.Unit != "bytes"
                || evidence.EvidenceType != "Observed" || evidence.ObservedAtUtc == default
                || (reference is DateTimeOffset referenceTime && evidence.ObservedAtUtc > referenceTime))
            {
                state = StorageSampleFreshness.Invalid;
                seen = true;
                return;
            }

            seen = true;
            if (evidence is { ValueStatus: "Present", Value: long count })
            {
                bytes = count;
                observedAt = evidence.ObservedAtUtc;
                state = reference is not DateTimeOffset now ? StorageSampleFreshness.Fresh
                    : now - evidence.ObservedAtUtc > maximumAge ? StorageSampleFreshness.Stale
                    : StorageSampleFreshness.Fresh;
                return;
            }

            if (evidence.Value is not null
                || evidence.ValueStatus is not ("NotAccessible" or "NotCollected" or "Missing" or "Unresolved"
                    or "Unavailable" or "AccessDenied" or "Denied" or "NotApplicable"))
                state = StorageSampleFreshness.Invalid;
        }
    }
}
