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

const BackupEvidenceAvailability available = BackupEvidenceAvailability.Available;
const BackupEvidenceAvailability unavailable = BackupEvidenceAvailability.Unavailable;
var start = DateTimeOffset.UnixEpoch.AddDays(10);
var end = start.AddDays(7);
var requested = new EventUtcInterval(start, end);
var declaration = new BackupScheduleDeclaration(start.ToOffset(TimeSpan.FromHours(2)), BackupScheduleFrequency.WeeklyUtc,
    2, BackupUtcWeekdays.Monday | BackupUtcWeekdays.Friday, BackupScheduleProvenance.OperatorDeclaration);
var key = Guid.Parse("8945d590-16a1-41f0-98cd-7b6fc28d7cbc");
var failed = new BackupRunObservation(key, start, BackupRunOutcome.Failed, BackupRunProvenance.ProviderHistory);
var excluded = new BackupRunObservation(Guid.NewGuid(), end, BackupRunOutcome.Succeeded, BackupRunProvenance.ImportedHistory);
Collection Report(BackupEvidenceAvailability schedule, BackupScheduleDeclaration? known,
    BackupEvidenceAvailability history, params BackupRunObservation[] rows) =>
    BackupScheduleReportEvidence.Project(schedule, known, history, rows, requested, end);
Observation Read(Collection report, string field) => report.Observations.Single(row => row.Field == field);

var known = Report(available, declaration, available, failed, excluded);
Check(known.Status == RunStatus.Success && Read(known, "scheduleDeclared") is { Value: true, EvidenceType: "Configured" } &&
    Read(known, "declarationProvenance").Value is "OperatorDeclaration",
    "A normalized declaration retains its explicit provenance and is separate from runtime.");
Check(Read(known, "recurrence").Value is "WeeklyUtc" && Read(known, "recurrenceInterval").Value is 2 &&
    Read(known, "utcWeekdays").Value is "Monday, Friday" && Read(known, "anchorUtc").Value is DateTimeOffset at &&
    at == start && at.Offset == TimeSpan.Zero, "Declared recurrence is expressed explicitly in UTC and round-trips.");
Check(Read(known, "observedFailed").Value is 1 && Read(known, "observedSucceeded").Value is 0 &&
    Read(known, "providerObservedRuns").Value is 1 && Read(known, "importedObservedRuns").Value is 0,
    "The half-open window excludes the upper-bound observation and retains independent provenance counts.");
var unknownHistory = Report(available, declaration, unavailable);
Check(unknownHistory.Status == RunStatus.Partial && Read(unknownHistory, "historyCoverage").Value is "Unavailable" &&
    Read(unknownHistory, "observedSucceeded") is { Value: null, ValueStatus: "Unresolved" } &&
    Read(unknownHistory, "scheduleDeclared").Value is true, "Unavailable history never becomes zero or erases a configured schedule.");
var unknownSchedule = Report(unavailable, null, available, failed);
Check(Read(unknownSchedule, "scheduleDeclared").Value is null && Read(unknownSchedule, "observedFailed").Value is 1,
    "Unavailable configuration leaves supplied history intact.");
var empty = Report(available, null, available);
Check(Read(empty, "scheduleDeclared").Value is false && Read(empty, "observedSucceeded").Value is 0 &&
    Read(empty, "historyCoverage").Value is "NoEvidence", "Observed empty evidence is explicit and distinct from unavailable evidence.");
var conflict = Report(available, declaration, available, failed, failed with { Outcome = BackupRunOutcome.Succeeded });
Check(conflict.Status == RunStatus.Partial && Read(conflict, "conflictingRunRecords").Value is 1 &&
    Read(conflict, "latestNonConflictingObservationUtc").Value is null, "Conflicting run records remain visible without inventing a last success.");

var path = Directory.CreateTempSubdirectory("emi-backup-report-");
try
{
    var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", start, end,
        known.Status, [new(Guid.NewGuid(), new("30", "Backup"), start, end, 0, known)]);
    ReportWriter.Write(report, path);
    var snapshot = ReportValidator.LoadSnapshot(path);
    var recovered = snapshot.Report?.Runs.SingleOrDefault()?.Result.Observations;
    Check(snapshot.Validation.Valid && recovered?.Single(row => row.Field == "observedFailed").Value is
        JsonElement { ValueKind: JsonValueKind.Number } number && number.GetInt32() == 1,
        "Validated standard JSON preserves numeric observed outcomes.");
    string html = File.ReadAllText(Path.Combine(path.FullName, "index.html"));
    Check(html.Contains("backup.schedule", StringComparison.Ordinal) && html.Contains("backup.history", StringComparison.Ordinal) &&
        html.Contains("requestedWindowEndExclusiveUtc", StringComparison.Ordinal),
        "The standard HTML output exposes separate declarations and requested history window.");
    Check(path.EnumerateFiles().All(file => !File.ReadAllText(file.FullName).Contains(key.ToString(), StringComparison.Ordinal)),
        "Opaque run identities never appear in the report package.");
}
finally { path.Delete(recursive: true); }
Console.WriteLine($"Backup schedule and history report fixture: {checks} checks passed.");
