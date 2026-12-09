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
const string secret = "EMI_SYNTH_POLICY_CANARY_A7F1";
var time = new Observation("windowsTime.policy", "configuredSyncModeClassification", "NTP", "UTC fixture source", now,
    EvidenceType: "Inferred");
var raw = time with { Field = "configuredPeers", Value = secret, Classification = DataClassification.Restricted };
var firewall = new Observation("firewall.policy.public", "firewallEnabled", true, "Supplied firewall Group Policy",
    now, EvidenceType: "Configured");
ScanReport Report(Observation[] timeRows, Observation[] firewallRows, RunStatus firewallStatus = RunStatus.Success) =>
    new("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, RunStatus.Partial,
        [new(Guid.NewGuid(), new("38", "Windows Time"), now, now, 0, new(RunStatus.Success, "fixture", timeRows)),
         new(Guid.NewGuid(), new("07", "Firewall"), now, now, 0, new(firewallStatus, "fixture", firewallRows))]);
var baseline = Report([time, raw], [firewall]);
var current = Report([time with { Value = "AllSync" }, raw with { Value = secret + "-changed" }], [firewall with { Value = false }]);
Observation Read(Collection collection, string field) => collection.Observations.Single(row => row.Field == field);
Collection Project(ScanReport after, params CanonicalPolicyField[] approved) =>
    AuthorizedPolicyDriftReport.Project(baseline, after, true, approved, now);

var selected = Project(current, CanonicalPolicyField.WindowsTimeMode);
Check(selected.Status == RunStatus.Success && Read(selected, "approvedFieldCount").Value is 1 &&
    Read(selected, "WindowsTimeMode").Value is "Modified" && selected.Observations.All(row => row.Field != "FirewallPublicEnabled"),
    "Only explicitly approved canonical fields are compared.");
var both = Project(current, CanonicalPolicyField.FirewallPublicEnabled, CanonicalPolicyField.WindowsTimeMode);
Check(Read(both, "WindowsTimeMode").Value is "Modified" && Read(both, "FirewallPublicEnabled").Value is "Modified" &&
    both.Observations.All(row => row.Classification == DataClassification.Restricted),
    "Two supported policy families combine as restricted states, not original values.");
var omitted = Project(Report([time], []), CanonicalPolicyField.FirewallPublicEnabled);
var observedMissing = new Observation(firewall.Entity, firewall.Field, null, firewall.Source, now,
    ValueStatus: "Missing", EvidenceType: "Configured");
var removed = Project(Report([time], [observedMissing]), CanonicalPolicyField.FirewallPublicEnabled);
var partial = Project(Report([time], [observedMissing], RunStatus.Partial), CanonicalPolicyField.FirewallPublicEnabled);
Check(Read(omitted, "FirewallPublicEnabled").Value is "Unknown" && Read(removed, "FirewallPublicEnabled").Value is "Removed" &&
    Read(partial, "FirewallPublicEnabled").Value is "Unknown",
    "Omission and partial coverage cannot establish removal; explicit same-source evidence can.");
var invalid = Project(Report([time with { Value = secret }], [firewall]), CanonicalPolicyField.WindowsTimeMode);
Check(Read(invalid, "WindowsTimeMode").Value is "Unknown", "Malformed or protected value text is not copied into a delta.");
var differentSource = Project(Report([time], [firewall with { Value = false, Source = "Supplied firewall local policy" }]),
    CanonicalPolicyField.FirewallPublicEnabled);
Check(Read(differentSource, "FirewallPublicEnabled").Value is "Unknown",
    "Unmatched policy provenance cannot establish a changed setting.");
var incompatible = AuthorizedPolicyDriftReport.Project(baseline, current, false, [CanonicalPolicyField.WindowsTimeMode], now);
Check(incompatible.Status == RunStatus.Partial && Read(incompatible, "comparedFieldCount").Value is 0 &&
    Project(current).Status == RunStatus.Skipped, "Ineligible snapshots and absence of authorization do not expose deltas.");
bool rejected = false;
try { _ = Project(current, (CanonicalPolicyField)999); }
catch (ArgumentException) { rejected = true; }
Check(rejected, "The bounded canonical allowlist cannot specify free-form paths or fields.");

var folder = Directory.CreateTempSubdirectory("emi-policy-drift-report-");
try
{
    var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now,
        both.Status, [new(Guid.NewGuid(), new("36", "Policy drift"), now, now, 0, both)]);
    ReportWriter.Write(report, folder);
    var snapshot = ReportValidator.LoadSnapshot(folder);
    var normalized = snapshot.Report?.Runs.SingleOrDefault()?.Result.Observations;
    Check(snapshot is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
        normalized?.Single(row => row.Field == "WindowsTimeMode").Value is JsonElement { ValueKind: JsonValueKind.String } element &&
        element.GetString() == "Modified", "Standard validated JSON preserves only canonical state evidence.");
    string html = File.ReadAllText(Path.Combine(folder.FullName, "index.html"));
    Check(html.Contains("FirewallPublicEnabled", StringComparison.Ordinal) &&
        folder.EnumerateFiles().All(file =>
        {
            string text = File.ReadAllText(file.FullName);
            return !text.Contains(secret, StringComparison.Ordinal) && !text.Contains("AllSync", StringComparison.Ordinal) &&
                !text.Contains("UTC fixture source", StringComparison.Ordinal);
        }), "Reports reveal no original settings, unrelated protected fields or raw provenance strings.");
}
finally { folder.Delete(recursive: true); }
Console.WriteLine($"Authorized canonical policy drift report fixture: {checks} checks passed.");
