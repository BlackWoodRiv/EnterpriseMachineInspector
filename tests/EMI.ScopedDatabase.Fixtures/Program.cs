using System.Text.Json;
using EMI.Abstractions;
using EMI.Application;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Reporting;
using Channels = EMI.Application.Analysis.ScopedDatabaseChannels;
using Kind = EMI.Application.Analysis.ScopedDatabaseDeclarationKind;
using Status = EMI.Application.Analysis.ScopedDatabaseReadStatus;

int checks = 0;
void Check(bool condition, string message)
{
    if (!condition)
        throw new InvalidOperationException(message);
    checks++;
}

var now = new DateTimeOffset(2026, 12, 10, 4, 0, 0, TimeSpan.Zero);
var clock = new FixtureClock(now);
Guid scope = Guid.NewGuid(), snapshot = Guid.NewGuid(), engine = Guid.NewGuid(), instance = Guid.NewGuid(),
    association = Guid.NewGuid(), catalogKey = Guid.NewGuid(), foreign = Guid.NewGuid();
var approval = new ApprovedScopedDatabaseInventory(scope, snapshot, now.AddMinutes(-1), now.AddMinutes(1), Channels.All);

ScopedDatabaseSource<T> Source<T>(Channels channel, Status status = Status.Supplied, IReadOnlyList<T>? rows = null) =>
    new(scope, snapshot, now, channel, status, rows);

var supplied = new ScopedDatabaseInputs(
    Source(Channels.Declarations, rows: new ScopedDatabaseDeclaration[]
    {
        new(engine, Kind.EngineDeclaration), new(engine, Kind.EngineDeclaration),
        new(association, Kind.ConfiguredAssociation)
    }),
    Source(Channels.ObservedInstances, rows: new[] { instance, instance }),
    Source<Guid>(Channels.DatabaseCatalog, rows: []),
    Source<Guid>(Channels.SchemaCatalog, Status.AccessDenied),
    Source<Guid>(Channels.ObjectCatalog, Status.Unsupported));

var modulePlan = Catalog.ForProfile("database").Where(item => item.Id == "14").ToArray();
async Task<ScanReport> Scan(ApprovedScopedDatabaseInventory? consent,
    Func<ApprovedScopedDatabaseInventory, CancellationToken, ValueTask<ScopedDatabaseInputs>> producer,
    CancellationToken token = default)
{
    ICollector collector = new ScopedDatabaseInventoryCollector(consent, producer, clock);
    return await new Scanner(new CollectorRegistry([collector]), clock).ScanAsync(
        "synthetic-machine", "database", modulePlan, token);
}

Task<ScanReport> Report(ApprovedScopedDatabaseInventory? consent, ScopedDatabaseInputs input) =>
    Scan(consent, (_, _) => ValueTask.FromResult(input));
Collection Result(ScanReport report) => report.Runs.Single().Result;
object? Field(Collection result, string entity, string field) =>
    result.Observations.SingleOrDefault(row => row.Entity == entity && row.Field == field)?.Value;

int invocations = 0;
ValueTask<ScopedDatabaseInputs> Probe(ApprovedScopedDatabaseInventory _, CancellationToken token)
{
    token.ThrowIfCancellationRequested();
    invocations++;
    return ValueTask.FromResult(supplied);
}

foreach (var blocked in new ApprovedScopedDatabaseInventory?[]
{
    null, approval with { ExpiresAt = now }, approval with { StartsAt = now.AddSeconds(1) },
    approval with { ExpiresAt = approval.StartsAt }, approval with { Snapshot = Guid.Empty },
    approval with { Scope = Guid.Empty }, approval with { StartsAt = default },
    approval with { Channels = Channels.None }, approval with { Channels = (Channels)32 }
})
{
    var denied = Result(await Scan(blocked, Probe));
    Check(denied is { Status: RunStatus.Skipped, ErrorCode: "DatabaseEvidenceScopeNotApproved", Observations.Count: 0 },
        "Invalid, expired, missing or premature approval must suppress evidence.");
}
Check(invocations == 0, "A rejected scope does not invoke the supplied producer.");

var closed = Result(await Scan(approval, (_, _) =>
{
    clock.Now = approval.ExpiresAt;
    return ValueTask.FromResult(supplied);
}));
clock.Now = now;
Check(closed is { Status: RunStatus.Partial, ErrorCode: "DatabaseEvidenceWindowClosed", Observations.Count: 0 },
    "Expiry during acquisition suppresses even otherwise valid evidence.");

var reversed = Result(await Scan(approval, (_, _) =>
{
    clock.Now = now.AddSeconds(-1);
    return ValueTask.FromResult(supplied);
}));
clock.Now = now;
Check(reversed.ErrorCode == "DatabaseEvidenceWindowClosed" && reversed.Observations.Count == 0,
    "A backwards wall clock cannot admit a snapshot.");

using (var cancelled = new CancellationTokenSource())
{
    var cancelledResult = Result(await Scan(approval, (_, _) =>
    {
        cancelled.Cancel();
        return ValueTask.FromResult(supplied);
    }, cancelled.Token));
    Check(cancelledResult is { Status: RunStatus.Cancelled, Observations.Count: 0 },
        "Cancellation during acquisition emits no supplied observations.");
}

var scan = await Scan(approval, Probe);
var result = Result(scan);
Check(invocations == 1 && scan.Runs.Single().Collector.Id == "14" && result.Status == RunStatus.Partial,
    "The standard Scanner consumes the opt-in module 14 collector.");
Check(Field(result, "database.declarations", "engineDeclarations") is 1 &&
    Field(result, "database.declarations", "configuredAssociations") is 1 &&
    Field(result, "database.instances", "independentlyObservedInstances") is 1,
    "Declarations and configured associations have separate counts; observed instances are independently counted.");
Check(Field(result, "database.catalog.databases", "coverage") is "ObservedEmpty" &&
    Field(result, "database.catalog.databases", "suppliedCatalogEntries") is 0 &&
    Field(result, "database.catalog.schemas", "coverage") is "AccessDenied" &&
    Field(result, "database.catalog.schemas", "suppliedCatalogEntries") is null &&
    Field(result, "database.catalog.objects", "coverage") is "Unsupported" &&
    Field(result, "database.catalog.objects", "suppliedCatalogEntries") is null,
    "Only explicitly supplied and empty catalog data may produce zero.");

var noObservation = Result(await Report(approval, supplied with { ObservedInstances = null }));
Check(Field(noObservation, "database.declarations", "engineDeclarations") is 1 &&
    Field(noObservation, "database.instances", "coverage") is "Missing" &&
    Field(noObservation, "database.instances", "independentlyObservedInstances") is null,
    "A declaration does not become an observed instance, and absence is not zero.");

var restricted = Result(await Report(approval with { Channels = Channels.DatabaseCatalog }, supplied));
Check(restricted is { Status: RunStatus.Success, Observations.Count: 2 } &&
    restricted.Observations.All(row => row.Entity == "database.catalog.databases"),
    "Unapproved channels do not appear in reports or affect coverage.");

var goodCatalog = Source(Channels.DatabaseCatalog, rows: new[] { catalogKey, catalogKey });
var observed = supplied.ObservedInstances!;
foreach (var (badInstance, expected) in new (ScopedDatabaseSource<Guid>, string)[]
{
    (observed with { Scope = foreign }, "ScopeMismatch"),
    (observed with { Snapshot = foreign }, "ScopeMismatch"),
    (observed with { Channel = Channels.SchemaCatalog }, "ScopeMismatch"),
    (observed with { CapturedAt = approval.StartsAt.AddTicks(-1) }, "ScopeMismatch"),
    (observed with { CapturedAt = now.AddTicks(1) }, "ScopeMismatch"),
    (observed with { Items = Enumerable.Repeat(instance, 257).ToArray() }, "OutsideSourceBudget"),
    (observed with { Items = [instance, Guid.Empty] }, "Invalid"),
    (observed with { Status = Status.Unsupported }, "Invalid"),
    (observed with { Status = (Status)99 }, "Invalid"),
    (observed with { Items = null }, "Invalid")
})
{
    var sibling = Result(await Report(approval, supplied with { ObservedInstances = badInstance, Databases = goodCatalog }));
    Check(Field(sibling, "database.instances", "coverage") is string actual && actual == expected &&
        Field(sibling, "database.instances", "independentlyObservedInstances") is null &&
        Field(sibling, "database.catalog.databases", "coverage") is "ObservedEntries" &&
        Field(sibling, "database.catalog.databases", "suppliedCatalogEntries") is 1,
        "An invalid, unmatched, mislabeled or over-budget instance source cannot erase good catalog evidence.");
}

var malformedCatalogScan = await Report(approval, supplied with
{
    Databases = goodCatalog,
    Schemas = Source<Guid>(Channels.SchemaCatalog, Status.AccessDenied, [foreign]),
    Objects = Source<Guid>(Channels.ObjectCatalog, rows: Enumerable.Repeat(foreign, 257).ToArray())
});
var malformedCatalog = Result(malformedCatalogScan);
Check(Field(malformedCatalog, "database.catalog.schemas", "coverage") is "Invalid" &&
    Field(malformedCatalog, "database.catalog.objects", "coverage") is "OutsideSourceBudget" &&
    Field(malformedCatalog, "database.catalog.databases", "suppliedCatalogEntries") is 1,
    "Malformed catalog siblings affect only their own channel.");

var folder = Directory.CreateTempSubdirectory("emi-supplied-database-");
try
{
    ReportWriter.Write(malformedCatalogScan, folder);
    var bundle = ReportValidator.LoadSnapshot(folder);
    string html = File.ReadAllText(Path.Combine(folder.FullName, "index.html"));
    string json = JsonSerializer.Serialize(bundle.Report, ReportWriter.Json);
    Check(bundle is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
        html.Contains("configuredAssociations", StringComparison.Ordinal) &&
        json.Contains("suppliedCatalogEntries", StringComparison.Ordinal),
        "The standard report writer emits valid JSON/HTML with bounded normalized observations.");
    Check(new[] { scope, snapshot, engine, instance, association, catalogKey, foreign }.All(id =>
        new[] { id.ToString("D"), id.ToString("N") }.All(form =>
            !html.Contains(form, StringComparison.OrdinalIgnoreCase) && !json.Contains(form, StringComparison.OrdinalIgnoreCase))),
        "Neither report contains input identifiers.");
    Check(!Result(malformedCatalogScan).Observations.Any(row => row.Field.Contains("reachab", StringComparison.OrdinalIgnoreCase)),
        "An observed instance or catalog entry never establishes reachability.");
}
finally { folder.Delete(recursive: true); }

Console.WriteLine($"Scoped database inventory: {checks} checks passed.");

sealed class FixtureClock(DateTimeOffset now) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = now;
    public override DateTimeOffset GetUtcNow() => Now;
}
