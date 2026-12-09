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
var a = Guid.Parse("73c1f597-3053-4f37-82be-44d0706e1d23");
var b = Guid.Parse("6024c543-314b-4c86-a209-8199dccaa6ff");
var c = Guid.NewGuid();
var zero = new ScopedBackupFileMetadata(a, BackupFileMetadataState.Observed, now, 0,
    now.AddSeconds(-120.5).ToOffset(TimeSpan.FromHours(2)));
var known = new ScopedBackupFileMetadata(b, BackupFileMetadataState.Observed, now, 32, now.AddMinutes(-4));
Observation Read(Collection collection, string field) => collection.Observations.Single(row => row.Field == field);

var complete = BackupFileMetadataReportEvidence.Project([a, b], [zero, known, zero], now);
Check(complete.Status == RunStatus.Success && Read(complete, "observedFiles").Value is 2 &&
    Read(complete, "observedByteSubtotal") is { Value: 32UL, Unit: "bytes" },
    "Repeated evidence is deduplicated and a zero-byte observed sample is not missing.");
Check(Read(complete, "newestObservedWriteAgeAtAssessment") is { Value: 120.5m, Unit: "seconds" } &&
    Read(complete, "newestObservedLastWriteUtc").Value is DateTimeOffset latest && latest.Offset == TimeSpan.Zero &&
    latest == now.AddSeconds(-120.5), "Write time remains UTC and age keeps subsecond precision.");
var partial = BackupFileMetadataReportEvidence.Project([a,b,c],
    [zero, new(b, BackupFileMetadataState.Locked), new(c, BackupFileMetadataState.AccessDenied)], now);
Check(partial.Status == RunStatus.Partial && Read(partial, "lockedFiles").Value is 1 &&
    Read(partial, "deniedFiles").Value is 1 && Read(partial, "observedByteSubtotal").Value is 0UL,
    "Locked and denied files are separately reported; observed zero remains a subtotal.");
var missing = BackupFileMetadataReportEvidence.Project([a,b],
    [new(a, BackupFileMetadataState.Missing)], now);
Check(Read(missing, "explicitlyMissingFiles").Value is 1 && Read(missing, "notSampledFiles").Value is 1 &&
    Read(missing, "observedByteSubtotal").Value is null, "Explicit absence does not replace unobserved evidence with zero bytes.");
var invalid = BackupFileMetadataReportEvidence.Project([a,b], [zero, zero with { LengthBytes = 1 },
    known with { LastWriteAt = now.AddTicks(1) }, new(c, BackupFileMetadataState.Observed, now, 99, now)], now);
Check(Read(invalid, "conflictingFiles").Value is 1 && Read(invalid, "invalidFiles").Value is 1 &&
    Read(invalid, "rejectedForeignClaims").Value is 1 && Read(invalid, "observedByteSubtotal").Value is null,
    "Conflicting, future and out-of-scope metadata cannot contribute totals.");
var overflow = BackupFileMetadataReportEvidence.Project([a,b], [zero with { LengthBytes = ulong.MaxValue }, known], now);
Check(overflow.Status == RunStatus.Partial && Read(overflow, "byteSubtotalOverflow").Value is true &&
    Read(overflow, "observedByteSubtotal").Value is null, "An overflowing subtotal is unknown rather than wrapped.");
var limited = BackupFileMetadataReportEvidence.Project([a],
    Enumerable.Repeat(zero, BackupFileMetadataReportEvidence.MaximumRows + 1).ToArray(), now);
Check(limited.Observations.Single() is { Field: "limitExceeded", Value: true },
    "The global sample cap fails closed without metadata.");

var path = Directory.CreateTempSubdirectory("emi-backup-metadata-report-");
try
{
    var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now,
        complete.Status, [new(Guid.NewGuid(), new("30", "Backup"), now, now, 0, complete)]);
    ReportWriter.Write(report, path);
    var snapshot = ReportValidator.LoadSnapshot(path);
    var recovered = snapshot.Report?.Runs.SingleOrDefault()?.Result.Observations;
    Check(snapshot is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
        recovered?.Single(item => item.Field == "observedByteSubtotal").Value is
            JsonElement { ValueKind: JsonValueKind.Number } size && size.GetUInt64() == 32,
        "Validated standard JSON preserves numeric scoped metadata under restricted classification.");
    string html = File.ReadAllText(Path.Combine(path.FullName, "index.html"));
    Check(html.Contains("newestObservedWriteAgeAtAssessment", StringComparison.Ordinal) &&
        html.Contains("do not establish restore readiness", StringComparison.OrdinalIgnoreCase) &&
        path.EnumerateFiles().All(file => !File.ReadAllText(file.FullName).Contains(a.ToString(), StringComparison.Ordinal)),
        "Standard HTML retains explicit age without exporting file identities or claiming readiness.");
}
finally { path.Delete(recursive: true); }
Console.WriteLine($"Backup-file metadata report fixture: {checks} checks passed.");
