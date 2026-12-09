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

const string canary = "EMI_SYNTH_FREE_TEXT_GUIDANCE_46DA";
const string advisoryId = "FIXTURE-ADVISORY-01";
const string packageName = "Fixture.Library";
const string vendor = "Fixture vendor release notes";
var at = DateTimeOffset.UnixEpoch.AddDays(10);
var row = new SecurityAdvisory(advisoryId, packageName, new(new(1, 0, 0, 0), new(1, 9, 0, 0)),
    AdvisorySeverity.High, vendor, canary);
var database = AdvisoryDatabase.Create(at, [row]);
Observation Read(Collection collection, string field) => collection.Observations.Single(item => item.Field == field);
var exact = OfflineAdvisoryReportEvidence.Project(database, [new("fixture.library", "1.5")], at);
Check(exact.Status == RunStatus.Success && Read(exact, "advisoryId").Value is advisoryId &&
    Read(exact, "severity").Value is "High" && Read(exact, "advisorySource").Value is vendor,
    "A confirmed match carries its supplied identifier, severity and approved provenance.");
Check(Read(exact, "confidence").Value is "Exact" && Read(exact, "manualGuidance").Value is string exactGuidance &&
    exactGuidance.Contains("supported update", StringComparison.Ordinal) &&
    !exactGuidance.Contains(canary, StringComparison.Ordinal),
    "Fixed guidance recommends a manual review instead of forwarding supplied free text.");
var uncertain = OfflineAdvisoryReportEvidence.Project(database, [new(packageName, "1.5-preview")], at);
Check(uncertain.Status == RunStatus.Partial && Read(uncertain, "confidence").Value is "Uncertain" &&
    Read(uncertain, "manualGuidance").Value is string unsure && unsure.StartsWith("Confirm", StringComparison.Ordinal),
    "An ambiguous package version first calls for verification, not a confirmed finding.");
var clear = OfflineAdvisoryReportEvidence.Project(database, [new(packageName, "2.0")], at);
Check(Read(clear, "noKnownAdvisoryInSuppliedSnapshot").Value is 1 &&
    clear.Coverage.Contains("does not establish safety", StringComparison.Ordinal) &&
    clear.Observations.All(item => item.Field != "manualGuidance"), "No match in a dated snapshot is not a safety conclusion.");
var unknown = OfflineAdvisoryReportEvidence.Project(database, [new(packageName, null)], at);
Check(unknown.Status == RunStatus.Partial && Read(unknown, "unknownPackageCount").Value is 1,
    "Missing version evidence stays distinct from a resolved no-match package.");
var excessive = AdvisoryDatabase.Create(at, Enumerable.Range(1, OfflineAdvisoryReportEvidence.MaximumReportFindings + 1)
    .Select(i => row with { AdvisoryId = $"FIXTURE-{i:D3}", Severity = i == 129 ? AdvisorySeverity.Critical : AdvisorySeverity.Low }));
var bounded = OfflineAdvisoryReportEvidence.Project(excessive, [new(packageName, "1.5")], at);
Check(bounded.Status == RunStatus.Partial && Read(bounded, "omittedFindings").Value is 1 &&
    bounded.Observations.First(item => item.Field == "advisoryId").Value is "FIXTURE-129",
    "The bounded view prioritizes exact higher-severity results and declares omissions.");
Check(exact.Observations.All(item => item.Classification == DataClassification.Restricted) &&
    Read(exact, "snapshotRetrievedAtUtc").Value is DateTimeOffset retrieved && retrieved == at,
    "A dated evaluation across supplied packages is classified restricted.");

var path = Directory.CreateTempSubdirectory("emi-offline-advisory-");
try
{
    var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", at, at,
        exact.Status, [new(Guid.NewGuid(), new("34", "Offline advisory"), at, at, 0, exact)]);
    ReportWriter.Write(report, path);
    var snapshot = ReportValidator.LoadSnapshot(path);
    var recovered = snapshot.Report?.Runs.SingleOrDefault()?.Result.Observations;
    Check(snapshot is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
        recovered?.Single(item => item.Field == "advisoryId").Value is JsonElement { ValueKind: JsonValueKind.String } id &&
        id.GetString() == advisoryId, "Validated standard JSON preserves the allowlisted finding evidence and restricted label.");
    string html = File.ReadAllText(Path.Combine(path.FullName, "index.html"));
    Check(html.Contains(vendor, StringComparison.Ordinal) && html.Contains("normal change control", StringComparison.Ordinal) &&
        path.EnumerateFiles().All(file => !File.ReadAllText(file.FullName).Contains(canary, StringComparison.Ordinal)),
        "HTML shows provenance and manual guidance while free-text input never leaves the project function.");
}
finally { path.Delete(recursive: true); }
Console.WriteLine($"Offline advisory report fixture: {checks} checks passed.");
