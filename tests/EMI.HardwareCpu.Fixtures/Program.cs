using System.Text.Json;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Reporting;
using Coverage = EMI.Application.Analysis.CpuEvidenceCoverage;
using Clock = EMI.Application.Analysis.CpuClockKind;

int checks = 0;
void Check(bool ok, string description)
{
    if (!ok) throw new InvalidOperationException(description);
    checks++;
}
var now = new DateTimeOffset(2026, 12, 9, 15, 0, 0, TimeSpan.Zero);
var first = new CpuSocketClaim(Guid.NewGuid(), 4, 8);
var second = new CpuSocketClaim(Guid.NewGuid(), 4, 8);
var cache = new CpuCacheClaim(Guid.NewGuid(), 2, 1_048_576);
var nominal = new CpuClockClaim(Clock.DeclaredNominal, 2000, now.AddMinutes(-1));
var low = new CpuClockClaim(Clock.ObservedSample, 1200, now.AddSeconds(-20));
var boost = new CpuClockClaim(Clock.ObservedSample, 3400, now.ToOffset(TimeSpan.FromHours(2)));
Collection Make(CpuSocketClaim[] sockets, CpuCacheClaim[] caches, CpuClockClaim[] clocks,
    Coverage socketCoverage = Coverage.Complete, Coverage cacheCoverage = Coverage.Complete) =>
    HardwareCpuEvidenceReport.Project(socketCoverage, sockets, cacheCoverage, caches, clocks, now);
Observation Field(Collection result, string field, string entity = "hardware.cpu") =>
    result.Observations.Single(item => item.Entity == entity && item.Field == field);

var observed = Make([second, first, first], [cache, cache], [boost, nominal, low]);
Check(observed.Status == RunStatus.Success && Field(observed, "observedSocketCount").Value is 2 &&
    Field(observed, "physicalCoreCount").Value is 8 && Field(observed, "logicalProcessorCount").Value is 16,
    "Duplicate socket evidence cannot inflate physical, core or logical counts.");
Check(Field(observed, "capacityTotal", "hardware.cpu.cache.L2") is { Value: 1_048_576L, Unit: "bytes" } &&
    Field(observed, "cacheRecordCount", "hardware.cpu.cache.L2").Value is 1, "Shared cache duplicates do not inflate capacity.");
Check(Field(observed, "maximumFrequency", "hardware.cpu.clock.DeclaredNominal").Value is 2000m &&
    Field(observed, "minimumFrequency", "hardware.cpu.clock.ObservedSample").Value is 1200m &&
    Field(observed, "maximumFrequency", "hardware.cpu.clock.ObservedSample") is { Value: 3400m, Unit: "MHz" } &&
    Field(observed, "lastEvidenceUtc", "hardware.cpu.clock.ObservedSample").Value is DateTimeOffset at &&
    at == now && at.Offset == TimeSpan.Zero, "Declared and measured frequency ranges remain independent in MHz and UTC.");
var invalid = Make([first, first with { LogicalProcessors = 3 }], [cache with { CapacityBytes = null }],
    [nominal, boost with { EvidenceAt = now.AddTicks(1) }]);
Check(invalid.Status == RunStatus.Partial && Field(invalid, "socketCoverage").Value is "ConflictingOrInvalid" &&
    Field(invalid, "physicalCoreCount").Value is null && Field(invalid, "cacheCoverage").Value is "Partial" &&
    Field(invalid, "capacityTotal", "hardware.cpu.cache.L2").Value is null &&
    Field(invalid, "invalidClockEvidenceCount").Value is 1,
    "Conflicting topology, missing cache capacity and future clock observations cannot become totals.");
const string measuredEntity = "hardware.cpu.clock.ObservedSample";
const string nominalEntity = "hardware.cpu.clock.DeclaredNominal";
Check(Field(invalid, "clockCoverage", measuredEntity).Value is "Invalid" &&
    Field(invalid, "rejectedSampleCount", measuredEntity).Value is 1 &&
    Field(invalid, "sampleCount", measuredEntity).Value is null &&
    Field(invalid, "clockCoverage", nominalEntity).Value is "Observed",
    "Rejected measured evidence is not unavailable evidence and cannot invalidate the independent nominal sample.");
var bounded = HardwareCpuEvidenceReport.Project(Coverage.Complete, [first], Coverage.Complete, [cache],
    [nominal, low, boost, low with { EvidenceAt = now.AddMinutes(-2) }], now, now.AddMinutes(-1));
Check(bounded.Status == RunStatus.Partial &&
    Field(bounded, "clockCoverage", measuredEntity).Value is "Partial" &&
    Field(bounded, "rejectedSampleCount", measuredEntity).Value is 1 &&
    Field(bounded, "sampleCount", measuredEntity).Value is 2 &&
    Field(bounded, "minimumFrequency", measuredEntity).Value is 1200m,
    "A stale sample is excluded while accepted measured samples remain available.");
Check(Field(bounded, "firstEvidenceUtc", measuredEntity).Value is DateTimeOffset earliest &&
    earliest == low.EvidenceAt && earliest.Offset == TimeSpan.Zero &&
    Field(bounded, "firstEvidenceUtc", nominalEntity).Value is DateTimeOffset boundary &&
    boundary == now.AddMinutes(-1) && boundary.Offset == TimeSpan.Zero,
    "The earliest accepted sample is normalized to UTC, including the exact approved boundary.");
var noClocks = HardwareCpuEvidenceReport.Project(Coverage.Complete, [first], Coverage.Complete, [cache], null, now);
Check(Field(noClocks, "rejectedSampleCount", measuredEntity).Value is null &&
    Field(noClocks, "firstEvidenceUtc", measuredEntity).Value is null &&
    Field(noClocks, "clockCoverage", measuredEntity).Value is "Unavailable",
    "No supplied clock source does not establish an observed rejection count or sampling interval.");

var emptyCache = Make([first], [], [nominal, low]);
Check(emptyCache.Status == RunStatus.Partial && Field(emptyCache, "cacheCoverage").Value is "Partial" &&
    Field(emptyCache, "physicalCoreCount").Value is 4 &&
    Field(emptyCache, "minimumFrequency", "hardware.cpu.clock.ObservedSample").Value is 1200m,
    "An empty cache inventory cannot establish complete CPU coverage or erase independent evidence.");
Check(!emptyCache.Observations.Any(item => item.Entity.StartsWith("hardware.cpu.cache.L", StringComparison.Ordinal)),
    "Missing cache records do not produce invented level totals.");
var absentCache = Make([first], [], [nominal, low], cacheCoverage: Coverage.Unavailable);
Check(absentCache.Status == RunStatus.Partial && Field(absentCache, "cacheCoverage").Value is "Unavailable",
    "Unavailable cache inventory is distinct from supplied but empty evidence.");
var unavailable = Make([], [], [], Coverage.Unavailable, Coverage.Unavailable);
Check(unavailable.Status == RunStatus.Partial && Field(unavailable, "socketCoverage").Value is "Unavailable" &&
    Field(unavailable, "observedSocketCount").Value is null &&
    Field(unavailable, "sampleCount", "hardware.cpu.clock.ObservedSample").Value is null,
    "Unobserved evidence is not a physical zero.");
Check(Make([first], [], [], Coverage.Unavailable).ErrorCode == "InvalidCpuEvidence" &&
    Make(Enumerable.Repeat(first, 257).ToArray(), [], []).ErrorCode == "CpuEvidenceLimitExceeded",
    "Contradictory coverage and input bounds fail closed.");

var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, observed.Status,
    [new(Guid.NewGuid(), new("03", "Hardware"), now, now, 0, observed)]);
var directory = Directory.CreateTempSubdirectory("emi-cpu-evidence-");
try
{
    ReportWriter.Write(report, directory);
    var snapshot = ReportValidator.LoadSnapshot(directory);
    var html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
    string exported = JsonSerializer.Serialize(snapshot.Report, ReportWriter.Json);
    Check(snapshot is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
        html.Contains("maximumFrequency", StringComparison.Ordinal) &&
        new[] { first.Socket, second.Socket, cache.Cache }.All(id =>
            !html.Contains(id.ToString(), StringComparison.Ordinal) && !exported.Contains(id.ToString(), StringComparison.Ordinal)),
        "The standard report contains only normalized scalar summaries, not hardware identity tokens.");
}
finally { directory.Delete(recursive: true); }
Console.WriteLine($"CPU evidence report: {checks} checks passed.");
