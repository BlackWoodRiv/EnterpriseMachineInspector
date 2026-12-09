using System.Text;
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

const string payload = "EMI_SYN_DIAGNOSTIC_BODY_0CA3";
const string auditModule = "EMI_SYN_MODULE_4F82";
var id = Guid.Parse("164f6776-f835-4e8d-aed3-ae36418879e1");
var now = DateTimeOffset.UnixEpoch.AddDays(10);
var segment = new LogSegmentInput(LogSegmentFormat.JsonLines,
    Encoding.UTF8.GetBytes("{\"message\":\"" + payload + "\"}\n"));
var audit = new OperationConsentAudit(id, auditModule, ScopedOperation.FileContent,
    OperationBudgetUnit.Bytes, 99, id, now, OperationConsentResult.Approved);
Observation Read(Collection collection, string field) => collection.Observations.Single(row => row.Field == field);
Collection Project(IEnumerable<OperationConsentAudit>? values, params LogSegmentInput[] segments) =>
    DiagnosticExclusionReportEvidence.Project(segments, new(1024, 8), values, now);

var result = Project([audit, audit with { Decision = OperationConsentResult.RequiresConsent },
    audit with { Decision = OperationConsentResult.BudgetExceeded }], segment);
Check(result.Status == RunStatus.Success && result.Observations.All(row => row.Classification == DataClassification.Restricted),
    "Diagnostic and decision counts belong to a restricted bundle.");
Check(Read(result, "consentDecisions").Value is 3 && Read(result, "approvedDecisions").Value is 1 &&
    Read(result, "requiresConsentDecisions").Value is 1 && Read(result, "rejectedOrInvalidDecisions").Value is 1,
    "Audit counts distinguish prior approvals, pending consent and rejected decisions.");
Check(Read(result, "validRecords").Value is 1 && Read(result, "segmentLimit").Value is "None",
    "Accepted diagnostic records preserve aggregate count without raw text.");
var omitted = Project(null, segment);
var empty = Project([], segment);
Check(omitted.Status == RunStatus.Partial && Read(omitted, "auditCoverage").Value is "NotSupplied" &&
    Read(omitted, "consentDecisions").Value is null && Read(empty, "consentDecisions").Value is 0,
    "Unprovided audit evidence is not an observed zero.");
var invalid = Project([audit with { Decision = (OperationConsentResult)99 }], segment);
Check(invalid.Status == RunStatus.Partial && Read(invalid, "auditCoverage").Value is "InvalidOrOverBudget" &&
    Read(invalid, "consentDecisions").Value is null && Read(invalid, "validRecords").Value is 1,
    "Invalid audit evidence does not erase independently valid logs.");
var limited = DiagnosticExclusionReportEvidence.Project([segment], new(1, 8), [audit], now);
Check(limited.Status == RunStatus.Partial && Read(limited, "segmentLimit").Value is "Bytes" &&
    Read(limited, "approvedDecisions").Value is 1, "Log byte limits do not masquerade as lost consent evidence.");

var path = Directory.CreateTempSubdirectory("emi-diagnostic-summary-");
try
{
    var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now,
        result.Status, [new(Guid.NewGuid(), new("16", "Application logs"), now, now, 0, result)]);
    ReportWriter.Write(report, path);
    var snapshot = ReportValidator.LoadSnapshot(path);
    var recovered = snapshot.Report?.Runs.SingleOrDefault()?.Result.Observations;
    Check(snapshot is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
        recovered?.Single(row => row.Field == "approvedDecisions").Value is
            JsonElement { ValueKind: JsonValueKind.Number } number && number.GetInt32() == 1,
        "Validated standard JSON retains counts and the restricted label.");
    string html = File.ReadAllText(Path.Combine(path.FullName, "index.html"));
    Check(html.Contains("Classification: Restricted", StringComparison.Ordinal) &&
        html.Contains("consentDecisions", StringComparison.Ordinal),
        "The standard HTML output marks the restricted aggregate contract.");
    Check(path.EnumerateFiles().All(file =>
    {
        string text = File.ReadAllText(file.FullName);
        return new[] { payload, auditModule, id.ToString() }.All(canary => !text.Contains(canary, StringComparison.Ordinal));
    }), "Report package never forwards payload text, module input strings or audit correlation identifiers.");
}
finally { path.Delete(recursive: true); }
Console.WriteLine($"Restricted aggregate diagnostic report fixture: {checks} checks passed.");
