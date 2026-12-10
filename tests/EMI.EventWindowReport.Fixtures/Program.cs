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

const string opaque = "EMI_SYNTH_SCOPE_81AC";
const long privateRecord = 817263549271;
var start = DateTimeOffset.UnixEpoch.AddDays(10);
var end = start.AddHours(1);
var interval = new EventUtcInterval(start.ToOffset(TimeSpan.FromHours(-5)), end.ToOffset(TimeSpan.FromHours(2)));
var sample = WindowsEventRecordProjection.Project(new(privateRecord, 301, 3, start));
Observation Read(Collection collection, string field) => collection.Observations.Single(row => row.Field == field);
Collection Project(WindowsEventReadOutcome outcome, DateTimeOffset? earliest = null, params WindowsEventRecordEvidence[] rows) =>
    EventWindowReportEvidence.Project(opaque, interval, new(outcome, rows), end, earliest);

var empty = Project(WindowsEventReadOutcome.SourceExhausted);
Check(empty.Status == RunStatus.Success && Read(empty, "acceptedRecordCount") is { Value: 0, Unit: "count" } &&
    Read(empty, "acceptedCountIsLowerBound").Value is false && Read(empty, "retentionBoundary").Value is "Unknown",
    "Exhaustion with no rows establishes observed zero, not retention coverage.");
Check(Read(empty, "requestedWindowStartInclusiveUtc").Value is DateTimeOffset lower && lower == start &&
    lower.Offset == TimeSpan.Zero && Read(empty, "evaluatedWindowEndExclusiveUtc").Value is DateTimeOffset upper && upper == end,
    "Requested and evaluated UTC windows carry explicit half-open endpoints.");
var capped = Project(WindowsEventReadOutcome.RecordLimitReached, start.AddMinutes(2), sample);
Check(capped.Status == RunStatus.Partial && Read(capped, "acceptedRecordCount").Value is 1 &&
    Read(capped, "acceptedCountIsLowerBound").Value is true && Read(capped, "evaluatedWindowStartInclusiveUtc").Value is null,
    "A cap reports the accepted lower bound without inventing the evaluated range.");
Check(Read(capped, "retentionBoundary").Value is "TruncatedStart" &&
    Read(capped, "earliestIndependentlyRetainedUtc").Value is DateTimeOffset retained && retained == start.AddMinutes(2),
    "Independently approved retention evidence stays separate from a capped query.");
var denied = Project(WindowsEventReadOutcome.AccessDenied, start, sample);
var unavailable = Project(WindowsEventReadOutcome.SourceUnavailable);
var cancelled = EventWindowReportEvidence.ProjectCancelled(opaque, interval, end);
Check(denied.Status == RunStatus.AccessDenied && unavailable.Status == RunStatus.Partial &&
    Read(unavailable, "queryState").Value is "Unavailable" && cancelled.Status == RunStatus.Cancelled,
    "Denied, unavailable and cancelled report outcomes are distinct.");
Check(new[] { denied, unavailable, cancelled }.All(result =>
    Read(result, "acceptedRecordCount").Value is null &&
    Read(result, "earliestIndependentlyRetainedUtc").Value is null &&
    Read(result, "evaluatedWindowEndExclusiveUtc").Value is null),
    "Unexecuted or denied sources cannot expose range, sample or count information.");
Check(Read(Project(WindowsEventReadOutcome.InvalidRecord, start, sample), "acceptedRecordCount").Value is null,
    "Invalid source data does not become an accepted sample count.");

var exhausted = Project(WindowsEventReadOutcome.SourceExhausted, null, sample);
Check(exhausted.Status == RunStatus.Success && Read(exhausted, "acceptedRecordCount").Value is 1,
    "The inclusive start is accepted across UTC offsets.");
var outOfWindow = Project(WindowsEventReadOutcome.SourceExhausted, null,
    sample with { Fields = sample.Fields with { Created = end } });
foreach (var rejected in new[]
{
    outOfWindow,
    Project(WindowsEventReadOutcome.SourceExhausted, null, sample with { Fields = sample.Fields with { Created = start.AddTicks(-1) } }),
    Project(WindowsEventReadOutcome.SourceExhausted, null, sample with { Fields = sample.Fields with { Level = 6 } }),
    Project(WindowsEventReadOutcome.SourceExhausted, null, sample with { Fields = sample.Fields with { RecordId = 0 } }),
    Project(WindowsEventReadOutcome.RecordLimitReached),
    Project(WindowsEventReadOutcome.RecordLimitReached, null, Enumerable.Repeat(sample, BoundedWindowsEventRead.MaxRecords + 1).ToArray())
})
    Check(rejected.Status == RunStatus.Partial && Read(rejected, "acceptedRecordCount").Value is null &&
        Read(rejected, "evaluatedWindowEndExclusiveUtc").Value is null,
        "An invalid supplied result cannot claim a count or evaluated UTC window.");

var path = Directory.CreateTempSubdirectory("emi-eventwindow-report-");
try
{
    var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", start, end,
        capped.Status, [new(Guid.NewGuid(), new("18", "Event Log"), start, end, 0, capped)]);
    ReportWriter.Write(report, path);
    var snapshot = ReportValidator.LoadSnapshot(path);
    var recovered = snapshot.Report?.Runs.SingleOrDefault()?.Result.Observations;
    Check(snapshot.Validation.Valid && recovered?.Single(row => row.Field == "acceptedRecordCount").Value is
        JsonElement { ValueKind: JsonValueKind.Number } number && number.GetInt32() == 1,
        "Validated standard JSON retains the capped accepted count.");
    string html = File.ReadAllText(Path.Combine(path.FullName, "index.html"));
    Check(html.Contains("acceptedCountIsLowerBound", StringComparison.Ordinal) &&
        html.Contains("earliestIndependentlyRetainedUtc", StringComparison.Ordinal),
        "The standard HTML output exposes explicit accepted-count and retention labels.");
    Check(path.EnumerateFiles().All(file =>
    {
        string text = File.ReadAllText(file.FullName);
        return !text.Contains(opaque, StringComparison.Ordinal) &&
            !text.Contains(privateRecord.ToString(System.Globalization.CultureInfo.InvariantCulture), StringComparison.Ordinal);
    }), "The report package never receives scope IDs or raw record identities.");

    var rejectedPath = path.CreateSubdirectory("rejected");
    var rejectedReport = report with { Status = outOfWindow.Status,
        Runs = [new(Guid.NewGuid(), new("18", "Event Log"), start, end, 0, outOfWindow)] };
    ReportWriter.Write(rejectedReport, rejectedPath);
    var rejectedSnapshot = ReportValidator.LoadSnapshot(rejectedPath);
    var rejectedRows = rejectedSnapshot.Report?.Runs.SingleOrDefault()?.Result.Observations;
    Check(rejectedSnapshot.Validation.Valid &&
        rejectedRows?.Single(row => row.Field == "acceptedRecordCount") is { ValueStatus: "Unresolved" } &&
        File.ReadAllText(Path.Combine(rejectedPath.FullName, "index.html")).Contains("Unresolved", StringComparison.Ordinal),
        "The standard HTML and validated JSON preserve unresolved coverage for an exclusive-end record.");
}
finally { path.Delete(recursive: true); }
Console.WriteLine($"Event window report fixture: {checks} checks passed.");
