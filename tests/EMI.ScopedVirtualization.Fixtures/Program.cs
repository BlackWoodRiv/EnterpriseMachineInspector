using EMI.Application;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Reporting;
using C = EMI.Application.Analysis.VirtualizationEvidenceCoverage;
using H = EMI.Application.Analysis.SuppliedHyperVInventoryRow;
using W = EMI.Application.Analysis.SuppliedWslInventoryRow;
using P = EMI.Application.Analysis.ScopedVirtualizationProviders;

var now = new DateTimeOffset(2026, 12, 10, 9, 0, 0, TimeSpan.Zero);
var clock = new FixtureClock(now);
var approval = new ApprovedVirtualizationScope(Guid.NewGuid(), Guid.NewGuid(), now.AddHours(-1), now.AddMinutes(1), P.HyperV | P.Wsl);
const string hyperVEntity = "virtualization.supplied.hyperV";
const string wslEntity = "virtualization.supplied.wsl";
int checks = 0;
int reads = 0;

SuppliedVirtualizationSnapshot<T> Snapshot<T>(P provider, C coverage, IReadOnlyList<T>? rows) where T : class =>
    new(approval.Scope, approval.Snapshot, now, provider, coverage, rows);

var vm = new H(1, new(C.Observed, SuppliedHyperVState.Off), new(C.Observed, 4), new(C.AccessDenied),
    new(C.Observed, 0), new(C.Observed, 2));
var distro = new W(2, new(C.Observed, SuppliedWslState.Stopped), new(C.Observed, SuppliedWslGeneration.Wsl2));
var hyperV = Snapshot(P.HyperV, C.Observed, new[] { vm });
var wsl = Snapshot(P.Wsl, C.Observed, new[] { distro });
var descriptor = Catalog.All.Single(item => item.Id == "28");

ScopedVirtualizationCollector Collector(ApprovedVirtualizationScope? scope,
    SuppliedVirtualizationSnapshot<H>? h, SuppliedVirtualizationSnapshot<W>? w) => new(scope,
    (allowed, _) => { Check(allowed == scope, "Hyper-V received approved scope"); reads++; return ValueTask.FromResult(h); },
    (allowed, _) => { Check(allowed == scope, "WSL received approved scope"); reads++; return ValueTask.FromResult(w); },
    clock);

Task<ScanReport> Scan(ScopedVirtualizationCollector collector) =>
    new Scanner(new CollectorRegistry([collector]), clock).ScanAsync("virtualization-fixture", "custom", [descriptor], default);
async Task<Collection> Collect(SuppliedVirtualizationSnapshot<H>? h, SuppliedVirtualizationSnapshot<W>? w) =>
    (await Scan(Collector(approval, h, w))).Runs.Single().Result;

static Observation Field(Collection result, string entity, string field) =>
    result.Observations.Single(item => item.Entity == entity && item.Field == field);

void Check(bool ok, string description)
{
    if (!ok) throw new InvalidOperationException(description);
    checks++;
}

foreach (var scope in new[] { null, approval with { ExpiresAt = now }, approval with { StartsAt = now.AddTicks(1) },
    approval with { Providers = P.None }, approval with { Providers = (P)8 }, approval with { Snapshot = Guid.Empty } })
{
    var skipped = (await Scan(Collector(scope, hyperV, wsl))).Runs.Single().Result;
    Check(skipped is { Status: RunStatus.Skipped, Observations.Count: 0 } && reads == 0,
        "An invalid or non-current approval must not call either provider");
}

var onlyHyperV = (await Scan(Collector(approval with { Providers = P.HyperV }, hyperV, wsl))).Runs.Single().Result;
Check(reads == 1 && Field(onlyHyperV, wslEntity, "providerCoverage").Value is "NotApproved" &&
    Field(onlyHyperV, hyperVEntity, "inventoryCount").Value is 1, "Only approved providers are invoked");

var complete = await Scan(Collector(approval, hyperV, wsl));
var result = complete.Runs.Single().Result;
Check(complete.Status == RunStatus.Partial && Field(result, hyperVEntity, "providerCoverage").Value is "Observed" &&
    Field(result, wslEntity, "providerCoverage").Value is "Observed", "Supplied evidence cannot claim native coverage");
Check(Field(result, hyperVEntity + ".row.1", "vmState").Value is "Off" &&
    Field(result, hyperVEntity + ".row.1", "virtualProcessorCount").Value is 4 &&
    Field(result, hyperVEntity + ".row.1", "assignedMemoryBytes") is { Value: null, ValueStatus: "NotAccessible" } &&
    Field(result, hyperVEntity + ".row.1", "virtualDiskAssociationCount").Value is 0 &&
    Field(result, hyperVEntity + ".row.1", "virtualNetworkAssociationCount").Value is 2,
    "Individual Hyper-V VM resource findings preserve zero, known state and denial independently");
Check(Field(result, wslEntity + ".row.1", "distributionState").Value is "Stopped" &&
    Field(result, wslEntity + ".row.1", "distributionGeneration").Value is 2,
    "WSL state and generation are independent observations");
Check((await Collect(hyperV with { Rows = [vm with { AssignedMemoryBytes = new(C.Observed, 0) }] }, wsl)).Observations
    .Any(item => item is { Field: "assignedMemoryBytes", Value: 0L, Unit: "bytes" }),
    "Assigned RAM is an explicit byte measure, including an observed zero");

var incomplete = await Collect(hyperV with { Coverage = C.Partial },
    wsl with { Rows = [distro with { State = null, Generation = new(C.Unsupported) }] });
Check(Field(incomplete, hyperVEntity, "inventoryCount") is { Value: null, ValueStatus: "Partial" } &&
    Field(incomplete, hyperVEntity + ".row.1", "virtualProcessorCount").Value is 4 &&
    Field(incomplete, wslEntity + ".row.1", "distributionState").ValueStatus == "NotCollected" &&
    Field(incomplete, wslEntity + ".row.1", "distributionGeneration").ValueStatus == "NotSupported",
    "Partial provider enumeration preserves accepted rows without asserting a total; missing WSL state is not Stopped");

var deniedMissing = await Collect(hyperV with { Coverage = C.AccessDenied, Rows = null }, null);
Check(Field(deniedMissing, hyperVEntity, "inventoryCount") is { Value: null, ValueStatus: "NotAccessible" } &&
    Field(deniedMissing, wslEntity, "inventoryCount") is { Value: null, ValueStatus: "NotCollected" },
    "Denied and missing providers do not look empty");
var observedEmpty = await Collect(hyperV with { Rows = [] }, wsl with { Coverage = C.Unsupported, Rows = null });
Check(Field(observedEmpty, hyperVEntity, "inventoryCount").Value is 0 &&
    Field(observedEmpty, wslEntity, "inventoryCount") is { Value: null, ValueStatus: "NotSupported" },
    "A provider must explicitly enumerate zero rows to report an empty inventory");

foreach (var (bad, expected) in new (SuppliedVirtualizationSnapshot<H>, string)[]
{
    (hyperV with { CapturedAt = now.AddMinutes(-11) }, "OutsideCaptureWindow"),
    (hyperV with { CapturedAt = now.AddTicks(1) }, "OutsideCaptureWindow"),
    (hyperV with { Scope = Guid.NewGuid() }, "ScopeMismatch"),
    (hyperV with { Snapshot = Guid.NewGuid() }, "ScopeMismatch"),
    (hyperV with { Provider = P.Wsl }, "ScopeMismatch"),
    (hyperV with { Rows = [vm, vm] }, "InvalidEvidence"),
    (hyperV with { Coverage = C.AccessDenied }, "InvalidEvidence"),
    (hyperV with { Rows = Enumerable.Range(1, 257).Select(i => vm with { Ordinal = i }).ToArray() }, "RowLimitExceeded")
})
{
    var mismatched = await Collect(bad, wsl);
    Check(Field(mismatched, hyperVEntity, "inventoryCount").ValueStatus == expected &&
        !mismatched.Observations.Any(item => item.Entity.StartsWith(hyperVEntity + ".row.", StringComparison.Ordinal)) &&
        Field(mismatched, wslEntity + ".row.1", "distributionGeneration").Value is 2,
        "A rejected Hyper-V snapshot cannot erase independently scoped WSL evidence");
}
var staleWsl = await Collect(hyperV, wsl with { CapturedAt = now.AddMinutes(-11) });
Check(Field(staleWsl, wslEntity, "inventoryCount").ValueStatus == "OutsideCaptureWindow" &&
    Field(staleWsl, hyperVEntity + ".row.1", "virtualProcessorCount").Value is 4, "Stale WSL preserves valid Hyper-V");

var invalidFields = await Collect(hyperV with { Rows = [vm with { VirtualProcessors = new(C.Observed, -1) }] },
    wsl with { Rows = [distro with { Generation = new(C.Observed, (SuppliedWslGeneration)3) }] });
Check(Field(invalidFields, hyperVEntity + ".row.1", "virtualProcessorCount").ValueStatus == "InvalidEvidence" &&
    Field(invalidFields, wslEntity + ".row.1", "distributionGeneration").ValueStatus == "InvalidEvidence" &&
    Field(invalidFields, wslEntity + ".row.1", "distributionState").Value is "Stopped",
    "An invalid normalized value only affects the corresponding field");
var failure = (await Scan(new(approval, (_, _) => throw new InvalidOperationException("fixture-error-never-export"),
    (_, _) => ValueTask.FromResult<SuppliedVirtualizationSnapshot<W>?>(wsl), clock))).Runs.Single().Result;
Check(Field(failure, hyperVEntity, "providerCoverage").Value is "ProviderFailure" &&
    Field(failure, wslEntity, "inventoryCount").Value is 1 &&
    !failure.Observations.Any(item => item.Value?.ToString() == "fixture-error-never-export"),
    "Provider failure neither erases a sibling nor emits raw exception text");

int afterExpiryReads = 0;
var expired = (await Scan(new(approval,
    (_, _) => { clock.Now = approval.ExpiresAt; return ValueTask.FromResult<SuppliedVirtualizationSnapshot<H>?>(hyperV); },
    (_, _) => { afterExpiryReads++; return ValueTask.FromResult<SuppliedVirtualizationSnapshot<W>?>(wsl); },
    clock))).Runs.Single().Result;
Check(expired is { ErrorCode: "VirtualizationWindowClosed", Observations.Count: 0 } && afterExpiryReads == 0,
    "Expiry during the first read bars the second read and blocks export");
clock.Now = now;

using (var cancel = new CancellationTokenSource())
{
    int afterCancelReads = 0;
    var cancelled = new ScopedVirtualizationCollector(approval,
        (_, _) => { cancel.Cancel(); return ValueTask.FromResult<SuppliedVirtualizationSnapshot<H>?>(hyperV); },
        (_, _) => { afterCancelReads++; return ValueTask.FromResult<SuppliedVirtualizationSnapshot<W>?>(wsl); }, clock);
    var cancelledReport = await new Scanner(new CollectorRegistry([cancelled]), clock)
        .ScanAsync("virtualization-fixture", "custom", [descriptor], cancel.Token);
    Check(cancelledReport.Runs.Single().Result is { Status: RunStatus.Cancelled, Observations.Count: 0 } && afterCancelReads == 0,
        "Cancellation blocks sibling reads and exports");
}

if (args is not ([] or [_])) throw new ArgumentException("Expected zero arguments or an existing report output directory.");
var directory = args is [var path] ? new DirectoryInfo(path) : Directory.CreateTempSubdirectory("emi-virtualization-fixture-");
try
{
    ReportWriter.Write(complete, directory);
    var snapshot = ReportValidator.LoadSnapshot(directory);
    var html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
    string json = File.ReadAllText(Path.Combine(directory.FullName, "summary.json"));
    Check(snapshot.Validation.Valid && snapshot.Classification == DataClassification.Restricted &&
        html.Contains("distributionGeneration", StringComparison.Ordinal) &&
        json.Contains("virtualProcessorCount", StringComparison.Ordinal) &&
        !json.Contains(wslEntity + ".row.2", StringComparison.Ordinal) &&
        !json.Contains(approval.Scope.ToString(), StringComparison.OrdinalIgnoreCase) &&
        !json.Contains(approval.Snapshot.ToString(), StringComparison.OrdinalIgnoreCase),
        "The standard offline HTML and validated JSON preserve accepted fields without exporting approval IDs");
}
finally { if (args.Length == 0) directory.Delete(recursive: true); }

Console.WriteLine($"Scoped virtualization fixture passed {checks} checks.");

sealed class FixtureClock(DateTimeOffset now) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = now;
    public override DateTimeOffset GetUtcNow() => Now;
}
