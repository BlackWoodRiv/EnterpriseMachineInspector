using System.Text.Json;
using EMI.Domain;
using EMI.Reporting;

int checks = 0;
void Check(bool pass, string message)
{
    if (!pass) throw new InvalidOperationException(message);
    checks++;
}

var now = DateTimeOffset.UnixEpoch.AddDays(10);
const string entity = "firewall.policy.public";
const string group = "Supplied firewall Group Policy";
const string local = "Supplied firewall local policy";
const string canary = "EMI_SYNTH_FIREWALL_PRIVATE_3D74";
var enabled = new Observation(entity, "firewallEnabled", true, group, now, EvidenceType: "Configured");
var disabled = enabled with { Value = false };
var missing = enabled with { Value = null, ValueStatus = "Missing" };
ScanReport Report(RunStatus status, params Observation[] rows) =>
    new("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, status,
        [new(Guid.NewGuid(), new("07", "Firewall"), now, now, 0, new(status, "fixture", rows))]);
SnapshotFieldChange Diff(Observation a, Observation b, RunStatus current = RunStatus.Success) =>
    SnapshotFields.CompareStableConfiguration(Report(RunStatus.Success, a), Report(current, b), true).Fields.Single().Change;

Check(Diff(enabled, disabled) == SnapshotFieldChange.Modified && Diff(disabled, disabled) == SnapshotFieldChange.Unchanged,
    "Changes in an allowlisted configured Boolean are distinguishable from identical values.");
Check(Diff(enabled, missing) == SnapshotFieldChange.Removed && Diff(missing, enabled) == SnapshotFieldChange.Added &&
    Diff(missing, missing) == SnapshotFieldChange.Unchanged, "Explicit same-source complete policy absence can establish change.");
Check(Diff(enabled, missing, RunStatus.Partial) == SnapshotFieldChange.Unknown &&
    Diff(enabled, missing with { ValueStatus = "NotAccessible" }) == SnapshotFieldChange.Unknown &&
    SnapshotFields.CompareStableConfiguration(Report(RunStatus.Success, enabled), Report(RunStatus.Success), true)
        .Fields.Single().Change == SnapshotFieldChange.Unknown,
    "Partial, unreadable and omitted rows never establish absence.");
Check(Diff(enabled, disabled with { Source = local }) == SnapshotFieldChange.Unknown &&
    Diff(enabled, disabled with { EvidenceType = "Observed" }) == SnapshotFieldChange.Unknown &&
    Diff(enabled, disabled with { Source = canary }) == SnapshotFieldChange.Unknown,
    "Unequal, runtime or unrecognized provenance cannot establish configured drift.");
Check(Diff(enabled, disabled with { Classification = DataClassification.Restricted }) == SnapshotFieldChange.Unknown &&
    Diff(enabled, disabled with { Value = canary }) == SnapshotFieldChange.Unknown &&
    Diff(enabled, disabled with { Unit = "count" }) == SnapshotFieldChange.Unknown,
    "Restricted, wrongly typed and differently unitized observations cannot drive canonical policy drift.");
Check(Diff(enabled, disabled with { Value = JsonSerializer.SerializeToElement(false) }) == SnapshotFieldChange.Modified,
    "Validated loaded JSON Booleans compare with typed Boolean observations.");
var comparison = SnapshotFields.CompareStableConfiguration(Report(RunStatus.Success,
    enabled, enabled with { Entity = canary }, enabled with { Field = canary, Value = canary }),
    Report(RunStatus.Success, disabled), true);
string json = JsonSerializer.Serialize(comparison, ReportWriter.Json);
Check(comparison.Fields.Count == 1 && !json.Contains(canary, StringComparison.Ordinal) &&
    !json.Contains(group, StringComparison.Ordinal) && !json.Contains("\"value\"", StringComparison.OrdinalIgnoreCase),
    "Diff exports only canonical keys and change state, never source strings or values.");
Check(SnapshotFields.CompareStableConfiguration(Report(RunStatus.Success, enabled),
    Report(RunStatus.Success, disabled, disabled), true).Fields.Single().Change == SnapshotFieldChange.Ambiguous,
    "Duplicate candidate evidence is ambiguous instead of being silently merged.");
Check(SnapshotFields.CompareStableConfiguration(Report(RunStatus.Success, enabled),
    Report(RunStatus.Success, disabled), false).Fields.Count == 0,
    "Incompatible or unconfirmed same-machine comparisons never emit policy deltas.");
Console.WriteLine($"Canonical firewall policy drift fixture: {checks} checks passed.");
