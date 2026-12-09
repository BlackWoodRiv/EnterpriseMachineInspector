using System.Text.Json;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Reporting;

int checks = 0;
void Check(bool pass, string message)
{
    if (!pass) throw new InvalidOperationException(message);
    checks++;
}

const FirewallProfileScope domain = FirewallProfileScope.Domain;
const FirewallProfileScope privateProfile = FirewallProfileScope.Private;
const FirewallProfileScope publicProfile = FirewallProfileScope.Public;
const FirewallPolicySource effective = FirewallPolicySource.EffectiveProvider;
const FirewallPolicySource declared = FirewallPolicySource.LocalDeclaration;
const FirewallPolicySource group = FirewallPolicySource.GroupPolicyDeclaration;
const FirewallDefaultAction allow = FirewallDefaultAction.Allow;
const FirewallDefaultAction block = FirewallDefaultAction.Block;
var now = DateTimeOffset.UnixEpoch.AddDays(10);
var domainEffective = new FirewallPolicySample(domain, effective, true, block, allow);
var privateEffective = new FirewallPolicySample(privateProfile, effective, false, allow, block);
var publicLocal = new FirewallPolicySample(publicProfile, declared, true, block, block);
var publicGroup = new FirewallPolicySample(publicProfile, group, false, allow, allow);
var publicEffective = new FirewallPolicySample(publicProfile, effective, true, block, allow);
Observation Read(Collection collection, FirewallProfileScope scope, FirewallPolicySource source, string field) =>
    collection.Observations.Single(row => row.Entity == $"firewall.profile.{scope}.{source}" && row.Field == field);

var partial = FirewallProfilePolicyReportEvidence.Project([domainEffective, privateEffective, publicLocal, publicGroup], now);
Check(partial.Status == RunStatus.Partial && Read(partial, domain, effective, "enabled").Value is true &&
    Read(partial, privateProfile, effective, "enabled").Value is false, "Named effective profiles retain known true and false.");
Check(Read(partial, publicProfile, effective, "enabled").Value is null &&
    Read(partial, publicProfile, declared, "enabled").Value is true &&
    Read(partial, publicProfile, group, "enabled").Value is false,
    "Conflicting provenance is visible without using local or group declarations as effective truth.");
Check(Read(partial, publicProfile, group, "policyProvenance") is { Value: "GroupPolicyDeclaration", EvidenceType: "Configured" } &&
    Read(partial, domain, effective, "policyProvenance") is { Value: "EffectiveProvider", EvidenceType: "Observed" },
    "Each source has explicit independent provenance.");
var complete = FirewallProfilePolicyReportEvidence.Project([publicEffective, privateEffective, domainEffective], now);
Check(complete.Status == RunStatus.Success && Read(complete, publicProfile, effective, "defaultOutbound").Value is "Allow" &&
    Read(complete, publicProfile, effective, "providerEvidenceFieldsObserved").Value is 3,
    "All three effective profiles can be observed independently within the selected scope.");
var conflict = FirewallProfilePolicyReportEvidence.Project(
    [domainEffective, privateEffective, publicEffective, publicEffective with { Enabled = false }], now);
Check(conflict.Status == RunStatus.Partial && Read(conflict, publicProfile, effective, "enabledEvidence").Value is "Conflicting" &&
    Read(conflict, publicProfile, effective, "defaultInbound").Value is "Block",
    "One conflicting Boolean does not erase independently consistent actions.");
var missing = FirewallProfilePolicyReportEvidence.Project([], now);
Check(missing.Status == RunStatus.Partial && Read(missing, domain, effective, "enabledEvidence").Value is "Unavailable" &&
    Read(missing, domain, effective, "providerEvidenceFieldsObserved").Value is 0,
    "Missing observations do not imply disabled firewall settings.");
Check(complete.Observations.All(row => row.Classification == DataClassification.Restricted) &&
    complete.Coverage.Contains("No rules", StringComparison.Ordinal), "The bounded profile evidence is restricted and never asserts exposure.");

var path = Directory.CreateTempSubdirectory("emi-firewall-profile-report-");
try
{
    var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now,
        complete.Status, [new(Guid.NewGuid(), new("07", "Firewall"), now, now, 0, complete)]);
    ReportWriter.Write(report, path);
    var snapshot = ReportValidator.LoadSnapshot(path);
    var recovered = snapshot.Report?.Runs.SingleOrDefault()?.Result.Observations;
    Check(snapshot is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
        recovered?.Single(item => item.Entity == "firewall.profile.Private.EffectiveProvider" && item.Field == "enabled").Value is
            JsonElement { ValueKind: JsonValueKind.False }, "Validated standard JSON preserves typed effective false.");
    string html = File.ReadAllText(Path.Combine(path.FullName, "index.html"));
    Check(html.Contains("firewall.profile.Domain.EffectiveProvider", StringComparison.Ordinal) &&
        html.Contains("firewall.profile.Private.EffectiveProvider", StringComparison.Ordinal) &&
        html.Contains("firewall.profile.Public.EffectiveProvider", StringComparison.Ordinal),
        "The standard HTML output presents all three scoped effective profiles.");
}
finally { path.Delete(recursive: true); }
Console.WriteLine($"Scoped firewall profile report fixture: {checks} checks passed.");
