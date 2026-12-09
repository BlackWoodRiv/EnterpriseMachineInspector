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

var now = DateTimeOffset.UnixEpoch.AddDays(10);
var window = new EventUtcInterval(now.AddDays(-7), now);
const BackupEvidenceAvailability available = BackupEvidenceAvailability.Available;
const BackupEvidenceAvailability unavailable = BackupEvidenceAvailability.Unavailable;
var a = new ApprovedBackupProduct(Guid.Parse("6024c543-314b-4c86-a209-8199dccaa6ff"), "Fixture Alpha");
var b = new ApprovedBackupProduct(Guid.Parse("9bfc2bd0-f72b-4190-85c6-53d931a8e228"), "Fixture Beta");
var runKey = Guid.Parse("73c1f597-3053-4f37-82be-44d0706e1d23");
var schedule = new BackupScheduleDeclaration(window.StartUtc, BackupScheduleFrequency.WeeklyUtc, 1, BackupUtcWeekdays.Monday,
    BackupScheduleProvenance.OperatorDeclaration);
var success = new BackupRunObservation(runKey, window.StartUtc, BackupRunOutcome.Succeeded, BackupRunProvenance.ProviderHistory);
var alpha = new BackupProductScheduleEvidence(a.Key, available, schedule, available, [success]);
var beta = new BackupProductScheduleEvidence(b.Key, unavailable, null, available,
    [success with { Outcome = BackupRunOutcome.Failed }, success with { RunKey = Guid.NewGuid(), CompletedAt = now }]);
const string prefix = "backup.scheduleInventory";
Collection Project(params BackupProductScheduleEvidence[] rows) =>
    ApprovedBackupScheduleInventoryReport.Project([b, a], rows, window, now);
Observation Read(Collection collection, string field, string path = "") =>
    collection.Observations.Single(row => row.Entity == prefix + path && row.Field == field);

var result = Project(beta, alpha);
Check(result.Status == RunStatus.Partial && Read(result, "approvedProductLabel", ".01").Value is "Fixture Alpha" &&
    Read(result, "approvedProductLabel", ".02").Value is "Fixture Beta", "Expected product scope is stable and explicit.");
Check(Read(result, "recurrence", ".01.schedule").Value is "WeeklyUtc" &&
    Read(result, "observedSucceeded", ".01.history").Value is 1 &&
    Read(result, "scheduleDeclared", ".02.schedule").Value is null &&
    Read(result, "observedFailed", ".02.history").Value is 1,
    "Same run key in two independently supplied product scopes cannot cross-bind outcomes; schedule denial does not erase runs.");
Check(Read(result, "observedSucceeded", ".02.history").Value is 0 &&
    Read(result, "requestedWindowEndExclusiveUtc", ".02.history").Value is DateTimeOffset upper && upper == now,
    "A current-time upper endpoint is excluded from recent history.");
Check(Read(Project(alpha), "productEvidenceState", ".02").Value is "NotSampled" &&
    Read(Project(alpha, alpha, beta), "productEvidenceState", ".01").Value is "Ambiguous" &&
    Read(Project(alpha, alpha, beta), "observedFailed", ".02.history").Value is 1,
    "Missing and duplicate product claims remain distinct without erasing independently valid history.");
var wrong = Project(alpha, beta with { ProductKey = Guid.NewGuid() });
Check(Read(wrong, "rejectedScopeClaims").Value is 1 && Read(wrong, "productEvidenceState", ".02").Value is "NotSampled",
    "A foreign claim cannot impersonate an approved product.");
var tooMany = Project(alpha with { History = Enumerable.Repeat(success, ApprovedBackupScheduleInventoryReport.MaximumRunRows + 1).ToArray() });
Check(tooMany.Status == RunStatus.Partial && tooMany.Observations.Single() is { Field: "inputLimitExceeded", Value: true },
    "A global row-budget excess fails closed before evidence is attributed.");
bool invalidWindow = false;
try
{
    _ = ApprovedBackupScheduleInventoryReport.Project([a], [alpha], new(window.StartUtc, now.AddTicks(1)), now);
}
catch (ArgumentOutOfRangeException) { invalidWindow = true; }
Check(invalidWindow, "Future history windows are not recent observed evidence.");

var path = Directory.CreateTempSubdirectory("emi-approved-schedule-report-");
try
{
    var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now,
        result.Status, [new(Guid.NewGuid(), new("30", "Backup"), now, now, 0, result)]);
    ReportWriter.Write(report, path);
    var snapshot = ReportValidator.LoadSnapshot(path);
    var recovered = snapshot.Report?.Runs.SingleOrDefault()?.Result.Observations;
    Check(snapshot is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
        recovered?.Single(item => item.Entity == prefix + ".02.history" && item.Field == "observedFailed").Value is
            JsonElement { ValueKind: JsonValueKind.Number } number && number.GetInt32() == 1,
        "Validated standard JSON preserves independently scoped numeric observations and classification.");
    string html = File.ReadAllText(Path.Combine(path.FullName, "index.html"));
    Check(html.Contains("Fixture Alpha", StringComparison.Ordinal) && html.Contains("Fixture Beta", StringComparison.Ordinal) &&
        html.Contains("no scheduler was invoked", StringComparison.OrdinalIgnoreCase) &&
        path.EnumerateFiles().All(file =>
        {
            string text = File.ReadAllText(file.FullName);
            return new[] { a.Key, b.Key, runKey }.All(key => !text.Contains(key.ToString(), StringComparison.Ordinal));
        }), "Standard HTML shows approved labels without exporting opaque product or history identity.");
}
finally { path.Delete(recursive: true); }
Console.WriteLine($"Approved backup schedule inventory fixture: {checks} checks passed.");
