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
var passed = new RestoreVerificationRecord(now.AddSeconds(-120.5).ToOffset(TimeSpan.FromHours(2)), RestoreVerificationOutcome.Passed,
    RestoreVerificationSource.ExerciseRegister);
const RestoreEvidenceAvailability historyAvailable = RestoreEvidenceAvailability.Available;
const BackupFilePresence present = BackupFilePresence.ObservedPresent;
const BackupFilePresence absent = BackupFilePresence.ObservedAbsent;
Observation Read(Collection collection, string field) => collection.Observations.Single(row => row.Field == field);
Collection Project(BackupFilePresence file, RestoreEvidenceAvailability source, params RestoreVerificationRecord[] rows) =>
    RecordedRestoreReportEvidence.Project(file, source, rows, now);

var recorded = Project(absent, historyAvailable, passed);
Check(Read(recorded, "fileObserved").Value is false && Read(recorded, "recordedRestoreOutcome").Value is "Passed" &&
    Read(recorded, "recordedRestoreProvenance").Value is "ExerciseRegister",
    "An explicit absent file now does not erase a historical pass from a named evidence category.");
Check(Read(recorded, "recordedRestoreCompletedAtUtc").Value is DateTimeOffset completed &&
    completed.Offset == TimeSpan.Zero && Read(recorded, "recordedRestoreAgeAtAssessment") is { Value: 120.5m, Unit: "seconds" },
    "The standard observation retains exact UTC publication and age units.");
var untested = Project(present, historyAvailable);
Check(Read(untested, "fileObserved").Value is true && Read(untested, "restoreTestCoverage").Value is "NoRecord" &&
    Read(untested, "recordedRestoreOutcome").Value is null,
    "A present file is not proof of any successful restore.");
var unavailable = Project(present, RestoreEvidenceAvailability.Unavailable);
Check(Read(unavailable, "fileObserved").Value is true && Read(unavailable, "restoreTestCoverage").Value is "Unavailable" &&
    Read(unavailable, "futureRecordExcluded").Value is null, "Unavailable history differs from observed empty history.");
var conflicted = Project(BackupFilePresence.Unknown, historyAvailable, passed, passed with { Outcome = RestoreVerificationOutcome.Failed });
Check(Read(conflicted, "restoreTestCoverage").Value is "Ambiguous" &&
    Read(conflicted, "recordedRestoreOutcome").Value is null &&
    Read(conflicted, "recordedRestoreProvenance").Value is "ExerciseRegister",
    "A same-time contradiction cannot be rendered as pass or fail, and independent provenance survives.");
var futureOnly = Project(present, historyAvailable, passed with { CompletedAt = now.AddTicks(1) });
Check(Read(futureOnly, "restoreTestCoverage").Value is "FutureOnly" &&
    Read(futureOnly, "futureRecordExcluded").Value is true && Read(futureOnly, "recordedRestoreAgeAtAssessment").Value is null,
    "Future-dated input is not recognized as a completed test.");
var newer = Project(BackupFilePresence.Unavailable, historyAvailable, passed, passed with
    { CompletedAt = now, Outcome = RestoreVerificationOutcome.Inconclusive, Source = RestoreVerificationSource.OperatorRecord });
Check(Read(newer, "fileObserved").Value is null && Read(newer, "recordedRestoreOutcome").Value is "Inconclusive" &&
    Read(newer, "recordedRestoreProvenance").Value is "OperatorRecord",
    "The latest recorded outcome stays visible independently of file-provider failure.");

var path = Directory.CreateTempSubdirectory("emi-recorded-restore-");
try
{
    var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now,
        recorded.Status, [new(Guid.NewGuid(), new("30", "Backup"), now, now, 0, recorded)]);
    ReportWriter.Write(report, path);
    var snapshot = ReportValidator.LoadSnapshot(path);
    var recovered = snapshot.Report?.Runs.SingleOrDefault()?.Result.Observations;
    Check(snapshot.Validation.Valid && recovered?.Single(row => row.Field == "recordedRestoreAgeAtAssessment").Value is
        JsonElement { ValueKind: JsonValueKind.Number } number && number.GetDecimal() == 120.5m,
        "Validated standard JSON preserves the recorded age as a number.");
    string html = File.ReadAllText(Path.Combine(path.FullName, "index.html"));
    Check(html.Contains("backup.archive", StringComparison.Ordinal) && html.Contains("backup.restoreTest", StringComparison.Ordinal) &&
        html.Contains("no restore was run", StringComparison.OrdinalIgnoreCase),
        "The standard HTML output keeps archive presence and historical tests as separate blocks.");
}
finally { path.Delete(recursive: true); }
Console.WriteLine($"Recorded restore report fixture: {checks} checks passed.");
