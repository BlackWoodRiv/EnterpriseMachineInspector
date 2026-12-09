using EMI.Domain;
using EMI.Application.Analysis;

internal static class StorageCapacityHealthTests
{
    public static void Run(Action<bool, string> check)
    {
        var now = DateTimeOffset.UnixEpoch;
        Observation Row(string field, object? value, string source, string status = "Present", string unit = "bytes") =>
            new("memory", field, value, source, now, unit, status);
        var shared = Row("installedPhysical", 2048UL, "GetPhysicallyInstalledSystemMemory");
        var memoryQuality = HardwareMemoryEvidenceQuality.Summarize([
            Row("systemPageSize", 4096, "Environment.SystemPageSize", unit: "KiB"),
            shared, shared,
            Row("usablePhysical", null, "GlobalMemoryStatusEx", "NotAccessible"),
            Row("availablePhysical", 0UL, "GlobalMemoryStatusEx"),
            Row("fixtureIgnored", "private synthetic text", "fixture")
        ]);
        check(memoryQuality == new HardwareMemoryQuality(1, 1, 1, 1, 1, 1, false),
            "Hardware quality distinguishes valid zero, unavailable, missing, mismatched units and ambiguous samples");
        check(HardwareMemoryEvidenceQuality.Summarize([
                Row("nativeAllocationGranularity", 0u, "GetNativeSystemInfo.dwAllocationGranularity"),
                Row("usablePhysical", 8192UL, "unverified source"),
                Row("systemPageSize", 4096, "Environment.SystemPageSize")]) is
                { Observed: 1, Invalid: 2 } &&
            HardwareMemoryEvidenceQuality.Summarize(new Observation[HardwareMemoryEvidenceQuality.MaximumEvidenceRows + 1])
                is { LimitExceeded: true, Observed: 0 },
            "Bad provenance and duplicate/over-budget input cannot manufacture observed hardware coverage");

        static StorageCapacityAssessment Assess(long? total, long? free) =>
            StorageCapacityHealth.Classify(total, free, warningPercent: 20, criticalPercent: 10);

        check(Assess(1000, 201) == new StorageCapacityAssessment(StorageCapacityStatus.Healthy, 20.1m),
            "Free space above the warning threshold is healthy");
        check(Assess(1000, 200) == new StorageCapacityAssessment(StorageCapacityStatus.Warning, 20m),
            "Equality at the warning threshold is a warning");
        check(Assess(1000, 101) == new StorageCapacityAssessment(StorageCapacityStatus.Warning, 10.1m),
            "A value above critical but below warning stays a warning");
        check(Assess(1000, 100) == new StorageCapacityAssessment(StorageCapacityStatus.Critical, 10m),
            "Equality at the critical threshold is critical");
        check(Assess(1000, 0) == new StorageCapacityAssessment(StorageCapacityStatus.Critical, 0m),
            "A full volume has a known zero percent free");
        check(Assess(1000, null) == new StorageCapacityAssessment(StorageCapacityStatus.Unknown, null)
            && Assess(null, 5).Status == StorageCapacityStatus.Unknown
            && Assess(null, null).Status == StorageCapacityStatus.Unknown,
            "Missing evidence is kept distinct from zero or invalid evidence");
        check(Assess(0, 0) == new StorageCapacityAssessment(StorageCapacityStatus.InvalidEvidence, null)
            && Assess(0, null).Status == StorageCapacityStatus.InvalidEvidence,
            "Zero total capacity is invalid, even with no free-space observation");
        check(Assess(-1, 0).Status == StorageCapacityStatus.InvalidEvidence
            && Assess(null, -1).Status == StorageCapacityStatus.InvalidEvidence
            && Assess(1000, 1001).Status == StorageCapacityStatus.InvalidEvidence,
            "Contradictory or negative byte counts are invalid");
        check(Assess(long.MaxValue, long.MaxValue) == new StorageCapacityAssessment(StorageCapacityStatus.Healthy, 100m)
            && Assess(long.MaxValue, long.MaxValue - 1).FreePercent < 100m,
            "Large capacities retain a valid percentage without overflowing");
        check(StorageCapacityHealth.Classify(100, 100, 100, 0).Status == StorageCapacityStatus.Warning
            && StorageCapacityHealth.Classify(100, 0, 100, 0).Status == StorageCapacityStatus.Critical,
            "Threshold endpoints are allowed and remain inclusive");
        check(Rejects<ArgumentOutOfRangeException>(() => StorageCapacityHealth.Classify(100, 10, 101, 10))
            && Rejects<ArgumentOutOfRangeException>(() => StorageCapacityHealth.Classify(100, 10, 10, -1))
            && Rejects<ArgumentOutOfRangeException>(() => StorageCapacityHealth.Classify(100, 10, -1, 0))
            && Rejects<ArgumentOutOfRangeException>(() => StorageCapacityHealth.Classify(100, 10, 20, 101)),
            "Out-of-range thresholds are rejected");
        check(Rejects<ArgumentException>(() => StorageCapacityHealth.Classify(100, 10, 10, 10))
            && Rejects<ArgumentException>(() => StorageCapacityHealth.Classify(null, null, 10, 20)),
            "Thresholds must be strictly ordered even with missing evidence");
    }

    private static bool Rejects<TException>(Action action) where TException : Exception
    {
        try
        {
            action();
            return false;
        }
        catch (TException exception)
        {
            return exception.GetType() == typeof(TException);
        }
    }
}
