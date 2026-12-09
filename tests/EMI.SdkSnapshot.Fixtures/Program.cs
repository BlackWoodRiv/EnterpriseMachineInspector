using System.Text.Json;
using EMI.Domain;
using EMI.Reporting;

int checks = 0;
void Check(bool ok, string description)
{
    if (!ok) throw new InvalidOperationException(description);
    checks++;
}
var now = new DateTimeOffset(2026, 12, 9, 15, 0, 0, TimeSpan.Zero);
const string oldVersion = "9.0.100";
const string kept = "10.0.101-Preview.1";
const string newVersion = "10.0.200";

ScanReport Make(string architecture, string coverage, string[] versions, int? count = null, string? error = null,
    string? customSource = null, string? version = null)
{
    string scope = $"registeredSdk:{architecture}";
    string source = customSource ?? $@"Registry:HKLM\SOFTWARE\dotnet\Setup\InstalledVersions\{architecture}\sdk (32-bit view)";
    Observation Row(string entity, string field, object? value, string? unit = null) =>
        new(entity, field, value, source, now, unit, value is null ? "NotAccessible" : "Present", "Configured");
    var rows = new List<Observation>
    {
        Row(scope, "sdkRegistrationCoverage", coverage),
        Row(scope, "sdkRegistrationCount", count ?? versions.Length, "count")
    };
    rows.AddRange(versions.Select(item => Row($"{scope}/{item}", "registeredSdkVersion", item)));
    var descriptor = new CollectorDescriptor("31", "Environment");
    if (version is not null)
        descriptor = descriptor with { Version = version };
    return new("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, RunStatus.Partial,
        [new(Guid.NewGuid(), descriptor, now, now, 0, new(RunStatus.Partial, "Synthetic registry declarations", rows, error))]);
}
SnapshotFieldChange State(ScanReport before, ScanReport after, string version) =>
    SnapshotFields.CompareStableConfiguration(before, after, true).Fields
        .Single(delta => delta.Key.Entity.EndsWith("/" + version, StringComparison.Ordinal)).Change;

var before = Make("x64", "Complete", [oldVersion, kept]);
var after = Make("x64", "Complete", [newVersion, kept.ToLowerInvariant()]);
Check(State(before, after, oldVersion) == SnapshotFieldChange.Removed &&
    State(before, after, newVersion) == SnapshotFieldChange.Added &&
    State(before, after, kept.ToLowerInvariant()) == SnapshotFieldChange.Unchanged,
    "Same canonical architecture and complete counts distinguish added, removed and unchanged registrations.");
Check(State(before, Make("x64", "NotAccessible", []), oldVersion) == SnapshotFieldChange.Unknown &&
    State(before, Make("x64", "Partial", [newVersion]), oldVersion) == SnapshotFieldChange.Unknown &&
    State(before, Make("x64", "Complete", [], count: 1), oldVersion) == SnapshotFieldChange.Unknown,
    "Denied, partial or internally incomplete source coverage cannot establish removal.");
Check(State(before, Make("arm64", "Complete", []), oldVersion) == SnapshotFieldChange.Unknown &&
    State(before, Make("x64", "Complete", [], error: "SdkInventoryLimit"), oldVersion) == SnapshotFieldChange.Unknown &&
    State(before, Make("x64", "Complete", [], version: "2"), oldVersion) == SnapshotFieldChange.Unknown,
    "Other architectures, budgets and different collector versions do not establish removal.");
Check(State(before, Make("x64", "Complete", [kept, kept.ToLowerInvariant()]), kept.ToLowerInvariant()) ==
    SnapshotFieldChange.Ambiguous, "Duplicate case-folded identity remains ambiguous.");
Check(State(before, Make("x64", "Complete", [], customSource: "Private-source-fixture"), oldVersion) ==
    SnapshotFieldChange.Unknown &&
    SnapshotFields.CompareStableConfiguration(before, after, false).Fields.Count == 0,
    "Unrecognized provenance and unconfirmed machine identity cannot generate definite deltas.");

var root = Directory.CreateTempSubdirectory("emi-sdk-comparison-");
try
{
    var baseline = root.CreateSubdirectory("baseline");
    var current = root.CreateSubdirectory("current");
    ReportWriter.Write(before, baseline);
    ReportWriter.Write(after, current);
    var result = SnapshotBundles.Compare(baseline, current, true);
    string json = JsonSerializer.Serialize(result, ReportWriter.Json);
    Check(result.Code == "Eligible" &&
        result.Changes?.Fields.Any(delta => delta.Change == SnapshotFieldChange.Removed) == true &&
        result.Changes.Fields.All(delta => delta.Key.Field == "registeredSdkVersion") &&
        !json.Contains("Registry:HKLM", StringComparison.Ordinal) &&
        !json.Contains("Synthetic registry declarations", StringComparison.Ordinal),
        "The existing bundle comparison exports only canonical registration identity and change state.");
}
finally { root.Delete(recursive: true); }

ScanReport Runtime(string view, string status, string[] versions, int? count = null, string framework = "Microsoft.NETCore.App")
{
    const string arch = "x64";
    string scope = $"sharedRuntime:{arch}/{framework}/{view}";
    string source = $@"Registry:HKLM\SOFTWARE\dotnet\Setup\InstalledVersions\{arch}\sharedfx\{framework} ({view} view)";
    Observation Row(string entity, string field, object? value, string? unit = null, string type = "Configured") =>
        new(entity, field, value, source, now, unit, value is null ? "NotAccessible" : "Present", type);
    var baseline = Make("x64", "Complete", []);
    var run = baseline.Runs[0];
    return baseline with { Runs = [run with { Result = run.Result with { Observations =
        [
            Row(scope, "runtimeRegistrationCoverage", status, type: "Inferred"),
            Row(scope, "registrationCount", count ?? versions.Length, "count"),
            ..versions.Select(v => Row(scope + "/" + v, "registeredVersion", v))
        ] } }] };
}
var runtimeBefore = Runtime("64-bit", "ReadableWithVersionLabels", [oldVersion, kept]);
var runtimeAfter = Runtime("64-bit", "ReadableWithVersionLabels", [kept, newVersion]);
Check(State(runtimeBefore, runtimeAfter, oldVersion) == SnapshotFieldChange.Removed &&
    State(runtimeBefore, runtimeAfter, newVersion) == SnapshotFieldChange.Added &&
    State(runtimeBefore, runtimeAfter, kept.ToLowerInvariant()) == SnapshotFieldChange.Unchanged,
    "Measured view and matching coverage identify only registration changes.");
Check(State(runtimeBefore, Runtime("32-bit", "ReadableWithoutVersionLabels", []), oldVersion) == SnapshotFieldChange.Unknown &&
    State(runtimeBefore, Runtime("64-bit", "ReadableWithoutVersionLabels", [], framework: "Microsoft.AspNetCore.App"), oldVersion) ==
        SnapshotFieldChange.Unknown,
    "Another Registry view or runtime family cannot establish absence.");
Check(State(runtimeBefore, Runtime("64-bit", "ReadableWithoutVersionLabels", []), oldVersion) == SnapshotFieldChange.Removed &&
    State(runtimeBefore, Runtime("64-bit", "ReadableWithoutVersionLabels", [newVersion]), oldVersion) == SnapshotFieldChange.Unknown &&
    State(runtimeBefore, Runtime("64-bit", "Truncated", []), oldVersion) == SnapshotFieldChange.Unknown &&
    State(runtimeBefore, Runtime("64-bit", "Missing", []), oldVersion) == SnapshotFieldChange.Unknown,
    "An explicit readable empty scope differs from contradictory, truncated or missing registration evidence.");

var runtimeFolder = Directory.CreateTempSubdirectory("emi-runtime-comparison-");
try
{
    var a = runtimeFolder.CreateSubdirectory("baseline");
    var b = runtimeFolder.CreateSubdirectory("current");
    ReportWriter.Write(runtimeBefore, a);
    ReportWriter.Write(runtimeAfter, b);
    var result = SnapshotBundles.Compare(a, b, true);
    string json = JsonSerializer.Serialize(result, ReportWriter.Json);
    Check(result.Code == "Eligible" &&
        result.Changes?.Fields.Any(delta => delta is { Change: SnapshotFieldChange.Removed, Key.Field: "registeredVersion" }) == true &&
        !json.Contains("Registry:HKLM", StringComparison.Ordinal), "Runtime changes round-trip with only canonical identities.");
}
finally { runtimeFolder.Delete(recursive: true); }
Console.WriteLine($"SDK and shared-runtime snapshot deltas: {checks} checks passed.");
