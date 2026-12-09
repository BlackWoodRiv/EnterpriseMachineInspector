using EMI.Application.Analysis;
using EMI.Domain;

internal static class MemoryInstalledGapTests
{
    internal static void Run(Action<bool, string> check)
    {
        var time = new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero);
        var installed = new Observation("memory", "installedPhysical", 1200UL,
            "GetPhysicallyInstalledSystemMemory", time, "bytes");
        var usable = new Observation("memory", "usablePhysical", 1000UL, "GlobalMemoryStatusEx", time, "bytes");
        var gap = new MemoryInstalledGapResult(MemoryInstalledGapStatus.Measured, 200);
        static MemoryInstalledGapResult Assess(params Observation[] evidence) => MemoryInstalledGap.Assess(evidence);

        check(Assess(installed, usable) == gap && Assess(usable, installed) == gap,
            "Memory installed gap: subtract same-snapshot unsigned byte counts regardless of input order");
        check(Assess(installed, usable with { Value = 1200UL }) ==
            new MemoryInstalledGapResult(MemoryInstalledGapStatus.Measured, 0),
            "Memory installed gap: matching capacity has a measured zero-byte difference");
        check(Assess(installed with { Value = ulong.MaxValue }, usable with { Value = 1UL }) ==
            new MemoryInstalledGapResult(MemoryInstalledGapStatus.Measured, ulong.MaxValue - 1),
            "Memory installed gap: preserves the unsigned byte range without overflow");
        check(Assess(installed, usable with { Field = "availablePhysical" }).Status ==
            MemoryInstalledGapStatus.MissingEvidence &&
            Assess(usable with { Entity = "other" }, installed).Status == MemoryInstalledGapStatus.MissingEvidence,
            "Memory installed gap: does not substitute available RAM or other entity measurements");
        check(Assess(installed with { Value = null, ValueStatus = "Unresolved" }, usable) ==
            new MemoryInstalledGapResult(MemoryInstalledGapStatus.MissingEvidence, null) &&
            Assess(installed, usable with { Value = null, ValueStatus = "NotAccessible" }).Status ==
            MemoryInstalledGapStatus.MissingEvidence,
            "Memory installed gap: absent or inaccessible evidence does not produce a difference");
        check(Assess(usable, installed with { Value = 999UL }) ==
            new MemoryInstalledGapResult(MemoryInstalledGapStatus.InconsistentEvidence, null) &&
            Assess(usable with { Value = 0UL }, installed).Status == MemoryInstalledGapStatus.InconsistentEvidence,
            "Memory installed gap: impossible capacity measurements are not missing evidence");
        check(Assess(installed, installed, usable).Status == MemoryInstalledGapStatus.InvalidEvidence &&
            Assess(installed, usable, usable with { Value = 999UL }).Status == MemoryInstalledGapStatus.InvalidEvidence,
            "Memory installed gap: rejects duplicate source fields even if they agree");
        check(Assess(installed with { Source = "GlobalMemoryStatusEx" }, usable).Status ==
            MemoryInstalledGapStatus.InvalidEvidence &&
            Assess(installed, usable with { Unit = "KiB" }).Status == MemoryInstalledGapStatus.InvalidEvidence &&
            Assess(installed, usable with { EvidenceType = "Configured" }).Status == MemoryInstalledGapStatus.InvalidEvidence,
            "Memory installed gap: validates source, units and observed provenance");
        check(Assess(installed, usable with { ObservedAtUtc = time.AddTicks(1) }).Status ==
            MemoryInstalledGapStatus.InvalidEvidence &&
            Assess(installed, usable with { ObservedAtUtc = default }).Status == MemoryInstalledGapStatus.InvalidEvidence,
            "Memory installed gap: requires matching non-default timestamps");
        check(Assess(installed, usable with { Value = 1000L }).Status == MemoryInstalledGapStatus.InvalidEvidence &&
            Assess(installed, usable with { Value = null }).Status == MemoryInstalledGapStatus.InvalidEvidence &&
            Assess(installed, usable with { ValueStatus = "Missing" }).Status == MemoryInstalledGapStatus.InvalidEvidence,
            "Memory installed gap: requires unsigned present counters or explicitly unavailable nulls");
        check(MemoryInstalledGap.Assess(Enumerable.Repeat(installed, MemoryInstalledGap.MaximumObservations + 1).ToArray()) ==
            new MemoryInstalledGapResult(MemoryInstalledGapStatus.ObservationLimitExceeded, null),
            "Memory installed gap: distinguishes over-limit input from missing and contradictory measurements");
    }
}
