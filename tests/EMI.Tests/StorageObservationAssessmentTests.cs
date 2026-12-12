using EMI.Application.Analysis;
using EMI.Domain;

internal static class StorageObservationAssessmentTests
{
    public static void Run(Action<bool, string> check)
    {
        const string volume = "Fixture-A";
        var observedAt = new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero);
        var capacity = new Observation(volume, "capacity", 1000L, "System.IO.DriveInfo", observedAt, "bytes");
        var free = capacity with { Field = "free", Value = 100L, ObservedAtUtc = observedAt.AddTicks(1) };

        StorageCapacityAssessment Assess(params Observation[] evidence) =>
            StorageObservationAssessment.Assess("fixture-a", evidence, warningPercent: 20, criticalPercent: 10);

        check(Assess(free, capacity) == new StorageCapacityAssessment(StorageCapacityStatus.Critical, 10m),
            "Storage assessment pairs case-insensitive volume names and the measured byte fields");
        check(Assess(capacity, free with { Value = 250L }) ==
            new StorageCapacityAssessment(StorageCapacityStatus.Healthy, 25m),
            "Matched normalized observations use the capacity classifier");
        check(Assess(capacity, free with { Entity = "Fixture-B" }) ==
            new StorageCapacityAssessment(StorageCapacityStatus.Unknown, null),
            "Observations for another volume are not paired");
        check(Assess(capacity, free with { Field = "availableToCaller" }, free with { Field = "used" }) ==
            new StorageCapacityAssessment(StorageCapacityStatus.Unknown, null),
            "Other byte measurements never substitute for total free space");
        check(Assess(capacity, free with { Value = null, ValueStatus = "NotAccessible" }) ==
            new StorageCapacityAssessment(StorageCapacityStatus.Unknown, null),
            "Inaccessible free space remains unknown");
        check(Assess(capacity, free, free) ==
            new StorageCapacityAssessment(StorageCapacityStatus.InvalidEvidence, null),
            "Even identical duplicate measurements are ambiguous");
        check(Assess(capacity, free, free with { Value = 900L }).Status == StorageCapacityStatus.InvalidEvidence
            && Assess(capacity, free with { Value = 900L }, free).Status == StorageCapacityStatus.InvalidEvidence,
            "Conflicting measurements are invalid regardless of order");
        check(Assess(capacity, free with { Value = 1000L, ValueStatus = "NotAccessible" }).Status ==
            StorageCapacityStatus.InvalidEvidence,
            "An inaccessible observation must not supply a byte count");
        check(Assess(capacity, free with { Value = null }).Status == StorageCapacityStatus.InvalidEvidence
            && Assess(capacity, free with { Value = "100" }).Status == StorageCapacityStatus.InvalidEvidence
            && Assess(capacity, free with { Value = 100.5m }).Status == StorageCapacityStatus.InvalidEvidence,
            "Present bytes require the collector's normalized long value");
        check(Assess(capacity, free with { Unit = "KiB" }).Status == StorageCapacityStatus.InvalidEvidence
            && Assess(capacity, free with { Source = "Untrusted fixture source" }).Status ==
                StorageCapacityStatus.InvalidEvidence
            && Assess(capacity, free with { EvidenceType = "Inferred" }).Status ==
                StorageCapacityStatus.InvalidEvidence
            && Assess(capacity, free with { ObservedAtUtc = default }).Status ==
                StorageCapacityStatus.InvalidEvidence,
            "Mismatched or missing units and provenance do not yield a health verdict");
        check(Assess(capacity, free with { Value = 1001L }).Status == StorageCapacityStatus.InvalidEvidence
            && Assess(capacity with { Value = 0L }, free with { Value = 0L }).Status ==
                StorageCapacityStatus.InvalidEvidence,
            "Impossible byte counts stay invalid through the adapter");

        StorageFreshnessAssessment Freshness(params Observation[] evidence) =>
            StorageObservationAssessment.AssessFreshness(volume, evidence, 20, 10,
                observedAt.AddMinutes(2), TimeSpan.FromMinutes(1));

        check(Freshness(capacity) == new StorageFreshnessAssessment(StorageSampleFreshness.Stale,
                StorageSampleFreshness.Missing, new(StorageCapacityStatus.Unknown, null)),
            "A stale capacity measurement and missing free space remain separate");
        var atBoundary = observedAt.AddMinutes(1);
        check(Freshness(capacity with { ObservedAtUtc = atBoundary }, free with { ObservedAtUtc = atBoundary }) is
            { Capacity: StorageSampleFreshness.Fresh, Free: StorageSampleFreshness.Fresh,
                Health.Status: StorageCapacityStatus.Critical },
            "The age boundary is inclusive and combines two valid fresh samples");
        check(Freshness(capacity, free with { ObservedAtUtc = atBoundary }).Health is
            { Status: StorageCapacityStatus.Unknown, FreePercent: null },
            "A stale measurement cannot yield a health verdict even with a fresh companion");
        check(Freshness(capacity, free with { Value = 1200L, ObservedAtUtc = atBoundary }) is
            { Capacity: StorageSampleFreshness.Stale, Free: StorageSampleFreshness.Fresh,
                Health.Status: StorageCapacityStatus.Unknown, Health.FreePercent: null },
            "Stale capacity cannot establish an impossible relationship with fresh free space");
        check(Freshness(capacity with { ObservedAtUtc = atBoundary }, free with { Value = 1200L }) is
            { Capacity: StorageSampleFreshness.Fresh, Free: StorageSampleFreshness.Stale,
                Health.Status: StorageCapacityStatus.Unknown, Health.FreePercent: null },
            "Stale free space cannot establish an impossible relationship with fresh capacity");
        check(Freshness(capacity with { Value = 0L }, free with { ObservedAtUtc = atBoundary }).Health.Status ==
                StorageCapacityStatus.InvalidEvidence &&
            Freshness(capacity with { ObservedAtUtc = atBoundary }, free with { Value = -1L }).Health.Status ==
                StorageCapacityStatus.InvalidEvidence,
            "Staleness never hides independently impossible capacity or free-space values");
        check(Freshness(capacity with { ObservedAtUtc = atBoundary },
            free with { Value = 1200L, ObservedAtUtc = atBoundary }).Health.Status == StorageCapacityStatus.InvalidEvidence,
            "Fresh contradictory capacity and free space remain invalid");
        check(Freshness(capacity, free with { ObservedAtUtc = observedAt.AddMinutes(3) }) is
            { Free: StorageSampleFreshness.Invalid, Health.Status: StorageCapacityStatus.InvalidEvidence },
            "A sample from the future is invalid and not classified as fresh");

        check(Freshness(capacity, free with { Value = null, ValueStatus = "NotAccessible",
            ObservedAtUtc = observedAt.AddMinutes(3) }) is
            { Free: StorageSampleFreshness.Invalid, Health.Status: StorageCapacityStatus.InvalidEvidence },
            "A future-dated access denial is invalid, not missing evidence");
        check(Freshness(capacity with { Value = null, ValueStatus = "NotCollected",
            ObservedAtUtc = observedAt.AddMinutes(3) }, free) is
            { Capacity: StorageSampleFreshness.Invalid, Health.Status: StorageCapacityStatus.InvalidEvidence },
            "A future-dated missing capacity declaration is invalid");
        check(Freshness(capacity, free with { Value = null, ValueStatus = "NotAccessible",
            ObservedAtUtc = observedAt.AddMinutes(2) }) is
            { Free: StorageSampleFreshness.Missing, Health.Status: StorageCapacityStatus.Unknown },
            "An inaccessible declaration at the reference instant remains missing");

        StorageFreshnessAssessment Timed(params Observation[] evidence) =>
            StorageObservationAssessment.AssessContemporaneous(volume, evidence, 20, 10,
                observedAt.AddMinutes(2), TimeSpan.FromMinutes(2), TimeSpan.FromSeconds(30));
        var exactSkew = observedAt.AddSeconds(30).ToOffset(TimeSpan.FromHours(2));
        check(Timed(free with { ObservedAtUtc = exactSkew }, capacity) is
            { PairTiming: StoragePairTiming.Comparable, Health.Status: StorageCapacityStatus.Critical },
            "Samples exactly at the skew limit are evaluated by absolute instant, not local offsets");
        check(Timed(capacity, free with { ObservedAtUtc = exactSkew.AddTicks(1) }) is
            { Capacity: StorageSampleFreshness.Fresh, Free: StorageSampleFreshness.Fresh,
                PairTiming: StoragePairTiming.Skewed, Health.Status: StorageCapacityStatus.Unknown, Health.FreePercent: null },
            "Two fresh but noncontemporaneous samples cannot yield a combined verdict");
        check(Timed(capacity, free with { Value = null, ValueStatus = "NotAccessible" }) is
            { PairTiming: StoragePairTiming.Unassessed, Free: StorageSampleFreshness.Missing },
            "Pair timing is not inferred when a measurement is missing");
        check(Timed(capacity, free with { Value = -1L, ObservedAtUtc = exactSkew.AddTicks(1) }) is
            { PairTiming: StoragePairTiming.Skewed, Health.Status: StorageCapacityStatus.InvalidEvidence },
            "Temporal skew does not hide an independently invalid negative measurement");
    }
}
