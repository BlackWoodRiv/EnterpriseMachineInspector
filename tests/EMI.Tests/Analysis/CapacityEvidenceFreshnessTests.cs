using System.Text.Json;
using EMI.Application.Analysis;
using EMI.Domain;

internal static class CapacityEvidenceFreshnessTests
{
    internal static void Run(Action<bool, string> check)
    {
        var asOf = DateTimeOffset.UnixEpoch.AddDays(1);
        var age = TimeSpan.FromMinutes(10);
        var volume = new Observation("VOLUME_IDENTIFIER_SENTINEL", "capacity", 67123659L, "System.IO.DriveInfo",
            asOf, "bytes");
        var memory = new Observation("memory", "usablePhysical", 1200UL, "GlobalMemoryStatusEx", asOf, "bytes");
        CapacityFreshnessResult Assess(Observation[] volumes, Observation[] ram) =>
            CapacityEvidenceFreshness.Assess(volumes, ram, asOf, age);

        var result = Assess(
            [volume, volume with { Field = "free", ObservedAtUtc = asOf - age },
                volume with { Field = "availableToCaller", ObservedAtUtc = asOf - age - TimeSpan.FromTicks(1) }],
            [memory with { ObservedAtUtc = asOf.AddTicks(1) },
                memory with { Field = "availablePhysical", Value = null, ValueStatus = "NotAccessible" },
                memory with { Field = "installedPhysical", Value = 1300UL, Source = "GetPhysicallyInstalledSystemMemory" }]);
        check(result.FixedVolume == new CapacityFreshnessCounts(2, 1, 0, 0, 0) &&
            result.Memory == new CapacityFreshnessCounts(1, 0, 1, 1, 0) && !result.LimitExceeded,
            "Capacity freshness: inclusive age and distinct fresh, stale, future and missing counts");
        check(Assess([volume with { ObservedAtUtc = asOf.ToOffset(TimeSpan.FromHours(2)) }], []).FixedVolume.Fresh == 1,
            "Capacity freshness: evidence timestamps compare by instant");
        check(Assess([volume with { EvidenceType = "Inferred" }, volume with { Unit = "KiB" },
                volume with { Value = 10UL }, volume with { Value = 0L }, volume with { ObservedAtUtc = default }],
                [memory with { Source = "Other" }, memory with { ValueStatus = "Missing" },
                    memory with { Field = "availablePhysical", Value = 0UL }]) is
                { FixedVolume.Invalid: 5, Memory.Invalid: 2, Memory.Fresh: 1 },
            "Capacity freshness: validates provenance, units, value status, types, and timestamps");
        check(Assess([volume with { Field = "used" }], [memory with { Entity = "other" }]) is
                { FixedVolume.CandidateCount: 0, Memory.CandidateCount: 0, LimitExceeded: false },
            "Capacity freshness: unrelated observations and empty families assert no evidence");
        check(Assess(Enumerable.Repeat(volume, CapacityEvidenceFreshness.MaximumObservations).ToArray(), [memory]) is
                { LimitExceeded: true, FixedVolume.CandidateCount: 0, Memory.CandidateCount: 0 },
            "Capacity freshness: over-limit input never reports partial counts");
        check(Assess([], [memory with { ObservedAtUtc = asOf.AddTicks(1), Value = null, ValueStatus = "Missing" }])
                .Memory == new CapacityFreshnessCounts(0, 0, 0, 1, 0),
            "Capacity freshness: a timestamp does not make missing measurement evidence present");
        string json = JsonSerializer.Serialize(result);
        check(!json.Contains("VOLUME_IDENTIFIER_SENTINEL", StringComparison.Ordinal) &&
            !json.Contains("67123659", StringComparison.Ordinal),
            "Capacity freshness: result omits volume identity and measurement");
        check(CapacityEvidenceFreshness.Assess([volume], [], asOf, TimeSpan.Zero).FixedVolume.Fresh == 1,
            "Capacity freshness: zero age allows evidence at the exact as-of instant");

        bool Rejects(DateTimeOffset invalidAsOf, TimeSpan invalidAge)
        {
            try
            {
                CapacityEvidenceFreshness.Assess([], [], invalidAsOf, invalidAge);
                return false;
            }
            catch (ArgumentOutOfRangeException)
            {
                return true;
            }
        }

        check(Rejects(default, age) && Rejects(asOf.ToOffset(TimeSpan.FromHours(1)), age) &&
            Rejects(asOf, TimeSpan.FromTicks(-1)), "Capacity freshness: policy must have explicit UTC and nonnegative age");
    }
}
