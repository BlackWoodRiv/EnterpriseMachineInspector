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
Console.WriteLine($"SDK snapshot deltas: {checks} checks passed.");
