using EMI.Application;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Reporting;
using Evidence = EMI.Application.Analysis.ContainerInventoryCoverage;

int checks = 0;
void Check(bool ok, string description)
{
    if (!ok) throw new InvalidOperationException(description);
    checks++;
}

var now = new DateTimeOffset(2026, 12, 10, 9, 0, 0, TimeSpan.Zero);
var clock = new FixtureClock(now);
var approval = new ApprovedContainerInventoryScope(Guid.NewGuid(), Guid.NewGuid(), LocalContainerEngine.Docker,
    now.AddMinutes(-1), now.AddMinutes(1));
var member = Guid.NewGuid();
var conflict = Guid.NewGuid();
var other = Guid.NewGuid();
SuppliedContainerCapture<T> Capture<T>(T evidence) => new(approval.Scope, approval.Snapshot, approval.Engine, now, evidence);
var version = Capture(new EngineVersionEvidence(approval.Scope, approval.Engine, EngineVersionCoverage.Observed, new(1, 2, 3)));
var full = new SuppliedContainerInputs(version, Capture(EngineDaemonAccess.AccessDenied),
    Capture(new SuppliedContainerInventory(Evidence.Observed,
        [new(member, ScopedContainerState.Running), new(member, ScopedContainerState.Running),
         new(conflict, ScopedContainerState.Stopped), new(conflict, ScopedContainerState.Paused)])),
    Capture(new SuppliedContainerMetadataInventory(Evidence.Observed,
        [new(member, 500, 568435456, ScopedContainerLogging.File),
         new(member, 500, 568435456, ScopedContainerLogging.File),
         new(other, null, null, ScopedContainerLogging.Disabled),
         new(conflict, -1, null, ScopedContainerLogging.Other)])));

int providerCalls = 0;
async Task<ScanReport> Scan(SuppliedContainerInputs inputs, ApprovedContainerInventoryScope? scope = null)
{
    var collector = new ScopedContainerInventoryCollector(scope ?? approval, (received, token) =>
    {
        token.ThrowIfCancellationRequested();
        providerCalls++;
        if (received.Scope != approval.Scope || received.Engine != approval.Engine)
            throw new InvalidOperationException("Unexpected injected scope.");
        return ValueTask.FromResult(inputs);
    }, clock);
    return await new Scanner(new CollectorRegistry([collector]), clock)
        .ScanAsync("fixture", "custom", [collector.Descriptor], default);
}

object? Field(ScanReport report, string field) =>
    report.Runs.Single().Result.Observations.SingleOrDefault(x => x.Field == field)?.Value;

var excluded = await Scan(full, approval with { ExpiresAt = now });
Check(excluded.Runs.Single().Result.Status == RunStatus.Skipped && providerCalls == 0, "Expired scope never invokes the metadata provider.");
var valid = await Scan(full);
Check(Field(valid, "observedEngineVersion") is "1.2.3" && Field(valid, "daemonAccessCoverage") is "AccessDenied",
    "Readable version and denied daemon evidence remain independent.");
Check(Field(valid, "containerInventoryCoverage") is "PartialEvidence" && Field(valid, "observedContainerCount") is 1 &&
    Field(valid, "containerState") is "Running" && Field(valid, "invalidOrConflictingContainerRows") is 2,
    "Identical member claims collapse; conflicting identities cannot invent a state.");
Check(Field(valid, "containerMetadataCoverage") is "PartialEvidence" && Field(valid, "cpuLimitEvidenceCount") is 1 &&
    Field(valid, "memoryLimitEvidenceCount") is 1 && Field(valid, "loggingFileCount") is 1 &&
    Field(valid, "loggingDisabledCount") is 1 && Field(valid, "inventoryMatchedMetadataCount") is 1,
    "Only valid resource and logging metadata contributes to aggregate or matched evidence.");
var zero = await Scan(full with { Containers = Capture(new SuppliedContainerInventory(Evidence.Observed, [])) });
var denied = await Scan(full with { Containers = Capture(new SuppliedContainerInventory(Evidence.AccessDenied, [])) });
Check(Field(zero, "containerInventoryCoverage") is "ObservedEmpty" && Field(zero, "observedContainerCount") is 0 &&
    Field(denied, "containerInventoryCoverage") is "AccessDenied" && Field(denied, "observedContainerCount") is null &&
    Field(denied, "observedMetadataCount") is 2 && Field(denied, "inventoryMatchedMetadataCount") is null,
    "A denied inventory is not an observed zero and does not erase independent metadata.");
var oversized = await Scan(full with
{
    Containers = Capture(new SuppliedContainerInventory(Evidence.Observed,
        Enumerable.Repeat(new SuppliedContainerState(member, ScopedContainerState.Running), 257).ToArray())),
    EngineVersion = version with { Snapshot = Guid.NewGuid() }
});
Check(Field(oversized, "engineVersionCoverage") is "ScopeMismatch" && Field(oversized, "observedEngineVersion") is null &&
    Field(oversized, "containerInventoryCoverage") is "OutsideSourceBudget" && Field(oversized, "observedContainerCount") is null &&
    Field(oversized, "observedMetadataCount") is 2 && Field(oversized, "daemonAccessCoverage") is "AccessDenied",
    "Foreign and oversized evidence cannot suppress independently accepted evidence.");
var inconsistent = await Scan(full with
{
    Metadata = Capture(new SuppliedContainerMetadataInventory(Evidence.Unsupported, [new(member, 500, null, ScopedContainerLogging.File)])),
    Containers = Capture(new SuppliedContainerInventory(Evidence.Observed,
        [new(member, ScopedContainerState.Stopped), new(member, ScopedContainerState.Running)]))
});
Check(Field(inconsistent, "containerMetadataCoverage") is "InvalidEvidence" && Field(inconsistent, "observedMetadataCount") is null &&
    Field(inconsistent, "containerInventoryCoverage") is "PartialEvidence" && Field(inconsistent, "observedContainerCount") is null,
    "Contradictory or wholly conflicting sources cannot appear empty.");


var memberLogging = Capture(new SuppliedContainerLoggingInventory(Evidence.Observed,
    [new(member, Evidence.Observed, ScopedContainerLogging.Disabled),
     new(other, Evidence.Observed, ScopedContainerLogging.File),
     new(conflict, Evidence.AccessDenied, null)]));
var loggingInputs = full with { EngineDefaultLogging = Capture(ScopedContainerLogging.File),
    MemberLogging = memberLogging };
var noLoggingApproval = await Scan(loggingInputs);
Check(Field(noLoggingApproval, "perContainerLoggingCoverage") is null,
    "Unapproved member logging evidence is not projected.");
var scopedLogging = await Scan(loggingInputs, approval with { ApprovedLoggingMembers = [member, conflict] });
Check(Field(scopedLogging, "perContainerLoggingCoverage") is "PartialEvidence" &&
    Field(scopedLogging, "observedLoggingMemberCount") is 1 &&
    Field(scopedLogging, "loggingMemberDifferentDefaultCategoryCount") is 1 &&
    Field(scopedLogging, "loggingMemberDeniedCount") is 1 &&
    Field(scopedLogging, "loggingMemberRejectedCount") is 1,
    "A separately approved observed member category is compared to the default; denial and foreign claims stay distinct.");
var missingDefault = await Scan(loggingInputs with { EngineDefaultLogging = null },
    approval with { ApprovedLoggingMembers = [member] });
Check(Field(missingDefault, "observedLoggingMemberCount") is 1 &&
    Field(missingDefault, "loggingMemberDifferentDefaultCategoryCount") is null,
    "No engine default evidence means no category comparison.");
var conflictLogging = await Scan(loggingInputs with { MemberLogging = Capture(new SuppliedContainerLoggingInventory(
    Evidence.Observed, [new(member, Evidence.Observed, ScopedContainerLogging.File),
        new(member, Evidence.Observed, ScopedContainerLogging.Disabled)])) },
    approval with { ApprovedLoggingMembers = [member] });
Check(Field(conflictLogging, "loggingMemberAmbiguousCount") is 1 &&
    Field(conflictLogging, "observedLoggingMemberCount") is 0 &&
    Field(conflictLogging, "cpuLimitEvidenceCount") is 1,
    "Conflicting member logging claims do not erase independent resource evidence.");
var beforeInvalid = providerCalls;
var badLoggingScope = await Scan(loggingInputs, approval with { ApprovedLoggingMembers = [member, member] });
Check(badLoggingScope.Runs.Single().Result.Status == RunStatus.Skipped && providerCalls == beforeInvalid,
    "Duplicate member approvals cannot invoke the provider.");

var folder = Directory.CreateTempSubdirectory("emi-synthetic-container-report-");
try
{
    ReportWriter.Write(valid, folder);
    Check(ReportValidator.LoadSnapshot(folder).Validation.Valid &&
        new[] { "index.html", "summary.json" }.All(file =>
        {
            var text = File.ReadAllText(Path.Combine(folder.FullName, file));
            return text.Contains("container.reportMember.1", StringComparison.Ordinal) &&
                new[] { member, conflict, other, approval.Scope, approval.Snapshot }.All(id =>
                    !text.Contains(id.ToString("D"), StringComparison.OrdinalIgnoreCase) &&
                    !text.Contains(id.ToString("N"), StringComparison.OrdinalIgnoreCase));
        }), "Standard offline reports retain report-local labels, never source identifiers.");
}
finally { folder.Delete(recursive: true); }

Console.WriteLine($"Scoped container evidence: {checks} checks passed.");

sealed class FixtureClock(DateTimeOffset utc) : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => utc;
}
