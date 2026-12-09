using EMI.Application.Analysis;
using EMI.Domain;

internal static class MemoryCapacityHealthTests
{
    public static void Run(Action<bool, string> check)
    {
        var timestamp = new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero);
        var usable = new Observation("memory", "usablePhysical", 1000UL, "GlobalMemoryStatusEx",
            timestamp, "bytes");
        var available = usable with { Field = "availablePhysical", Value = 200UL };
        var installed = usable with
        {
            Field = "installedPhysical", Value = 2000UL, Source = "GetPhysicallyInstalledSystemMemory"
        };

        StorageCapacityAssessment Assess(params Observation[] evidence) =>
            MemoryCapacityHealth.Assess(evidence, warningPercent: 20, criticalPercent: 10);

        check(Assess(installed, available, usable) == new StorageCapacityAssessment(StorageCapacityStatus.Warning, 20m)
            && Assess(usable, available with { Value = 201UL }).Status == StorageCapacityStatus.Healthy
            && Assess(usable, available with { Value = 100UL }).Status == StorageCapacityStatus.Critical,
            "Memory thresholds are inclusive and use OS-usable instead of installed bytes");
        check(Assess(installed, available) == new StorageCapacityAssessment(StorageCapacityStatus.Unknown, null)
            && Assess(usable, installed).Status == StorageCapacityStatus.Unknown,
            "Installed RAM cannot substitute for either memory observation");
        check(Assess(usable, available with { Entity = "other" }).Status == StorageCapacityStatus.Unknown,
            "Measurements from a different entity are ignored");
        check(Assess(usable, available with { Value = null, ValueStatus = "NotAccessible" }) ==
                new StorageCapacityAssessment(StorageCapacityStatus.Unknown, null)
            && Assess(usable with { Value = null, ValueStatus = "AccessDenied" }, available).Status ==
                StorageCapacityStatus.Unknown,
            "Unavailable memory evidence does not produce a health decision");
        check(Assess(usable, available, available).Status == StorageCapacityStatus.InvalidEvidence
            && Assess(usable, usable with { Value = 900UL }, available).Status ==
                StorageCapacityStatus.InvalidEvidence,
            "Duplicate measurements do not pair, even when their values match");
        check(Assess(usable, available with { ObservedAtUtc = timestamp.AddTicks(1) }).Status ==
                StorageCapacityStatus.InvalidEvidence
            && Assess(usable, available with { Source = "OtherSource" }).Status ==
                StorageCapacityStatus.InvalidEvidence
            && Assess(usable, available with { EvidenceType = "Inferred" }).Status ==
                StorageCapacityStatus.InvalidEvidence
            && Assess(usable, available with { Unit = "KiB" }).Status == StorageCapacityStatus.InvalidEvidence,
            "Memory comparisons cannot combine different snapshots, units or provenance");
        check(Assess(usable, available with { Value = "200" }).Status == StorageCapacityStatus.InvalidEvidence
            && Assess(usable, available with { Value = null }).Status == StorageCapacityStatus.InvalidEvidence
            && Assess(usable, available with { ValueStatus = "Missing" }).Status ==
                StorageCapacityStatus.InvalidEvidence,
            "Only valid present unsigned counters or explicitly unavailable nulls are accepted");
        check(Assess(usable with { Value = 0UL }, available with { Value = 0UL }).Status ==
                StorageCapacityStatus.InvalidEvidence
            && Assess(usable, available with { Value = 1001UL }).Status ==
                StorageCapacityStatus.InvalidEvidence,
            "Zero usable capacity or availability exceeding usable capacity is invalid");
        check(Assess(usable with { Value = ulong.MaxValue }, available with { Value = ulong.MaxValue }) ==
                new StorageCapacityAssessment(StorageCapacityStatus.Healthy, 100m)
            && Assess(usable, available with { Value = 0UL }) ==
                new StorageCapacityAssessment(StorageCapacityStatus.Critical, 0m),
            "Unsigned memory counters retain the full range without arithmetical overflow");
        check(Assess(Enumerable.Repeat(installed, 4097).ToArray()).Status ==
            StorageCapacityStatus.InvalidEvidence, "Memory assessment bounds observation input");
    }
}
