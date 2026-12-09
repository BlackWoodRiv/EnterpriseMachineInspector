using System.Text.Json;
using EMI.Domain;
using EMI.Reporting;
using S = EMI.Reporting.OsInventorySource;
using C = EMI.Reporting.OsInventoryCoverage;

int checks = 0;
void Check(bool ok, string description)
{
    if (!ok) throw new InvalidOperationException(description);
    checks++;
}
var now = new DateTimeOffset(2026, 12, 9, 15, 0, 0, TimeSpan.Zero);
var at = now.AddMinutes(-3).ToOffset(TimeSpan.FromHours(2));
OsInventorySample Sample(S source, C state, int? count) => new(source, state, count, at);
Collection Make(S[] sources, params OsInventorySample[] rows) => OperatingSystemInventoryReport.Project(rows, sources, now);
Observation Row(Collection result, S source, string field) =>
    result.Observations.Single(row => row.Entity == $"os.inventory.{source}" && row.Field == field);
bool State(Collection result, S source, string value) =>
    Equals(Row(result, source, "sourceCoverage").Value, value);

var six = Enum.GetValues<S>();
var complete = Make(six.Reverse().ToArray(), six.Select((s, i) => Sample(s, C.Complete, i)).Reverse().ToArray());
Check(complete.Status == RunStatus.Success && complete.Observations.Count == 12 &&
    complete.Observations.First().Entity == "os.inventory.OptionalFeatures", "Ordering is deterministic.");
Check(State(complete, S.OptionalFeatures, "Complete") &&
    Equals(Row(complete, S.OptionalFeatures, "observedCount").Value, 0) &&
    Row(complete, S.Runtime, "observedCount").ObservedAtUtc.Offset == TimeSpan.Zero &&
    Row(complete, S.Runtime, "observedCount").ObservedAtUtc == at, "A complete zero and UTC evidence time are preserved.");
var mixed = Make([S.OptionalFeatures, S.ServerRoles, S.Runtime, S.Sdk, S.RegionalSettings],
    Sample(S.ServerRoles, C.Unsupported, null), Sample(S.Runtime, C.Partial, 3),
    Sample(S.RegionalSettings, C.Denied, null), Sample(S.SystemSettings, C.Complete, 7231),
    Sample(S.Sdk, C.Complete, 1));
Check(mixed.Status == RunStatus.Partial && State(mixed, S.OptionalFeatures, "NotCollected") &&
    State(mixed, S.ServerRoles, "Unsupported") && State(mixed, S.RegionalSettings, "Denied"), "Coverage remains source-specific.");
Check(State(mixed, S.Runtime, "Partial") && Equals(Row(mixed, S.Runtime, "observedCount").Value, 3) &&
    Equals(Row(mixed, S.Sdk, "observedCount").Value, 1) &&
    Row(mixed, S.ServerRoles, "observedCount").ValueStatus == "Unresolved", "Observed sample size is not a total.");
var malformed = Make([S.OptionalFeatures, S.ServerRoles, S.Runtime, S.Sdk, S.SystemSettings],
    Sample(S.OptionalFeatures, C.Partial, 0), Sample(S.ServerRoles, C.Denied, 4),
    Sample(S.Runtime, C.Complete, 8193), Sample(S.Sdk, C.Complete, 4) with { ObservedAt = now.AddSeconds(1) },
    Sample(S.SystemSettings, C.Complete, 2), Sample(S.SystemSettings, C.Complete, 2));
Check(new[] {S.OptionalFeatures, S.ServerRoles, S.Runtime, S.Sdk}.All(s => State(malformed, s, "Invalid") &&
    Row(malformed, s, "observedCount").Value is null) && State(malformed, S.SystemSettings, "Ambiguous"),
    "Invalid, future and duplicate evidence cannot retain a count.");
Check(Make([], Sample(S.Runtime, C.Complete, 1)).Status == RunStatus.Skipped, "There is no implicit selection.");
void Reject(Action act, string description)
{
    try { act(); }
    catch (ArgumentException) { Check(true, description); return; }
    throw new InvalidOperationException(description);
}
Reject(() => Make([S.Sdk, S.Sdk]), "Reject duplicate requested sources.");
Reject(() => Make([(S)100]), "Reject unknown requested sources.");
Reject(() => Make([S.Sdk], Enumerable.Repeat(Sample(S.Sdk, C.Complete, 1), 13).ToArray()), "Bound the entire input.");
var json = JsonSerializer.Serialize(mixed, ReportWriter.Json);
Check(!json.Contains("SystemSettings", StringComparison.Ordinal) &&
    !json.Contains("7231", StringComparison.Ordinal) &&
    mixed.Observations.All(o => o.Classification == DataClassification.Restricted), "Unselected data cannot leak into serialization.");
Console.WriteLine($"Scoped OS inventory report fixture: {checks} checks passed.");
