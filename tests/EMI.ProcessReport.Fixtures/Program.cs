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

var timestamp = DateTimeOffset.UnixEpoch.AddDays(1).ToOffset(TimeSpan.FromHours(2));
var instance = Guid.Parse("2a933864-e82d-4851-a729-fb28283d6171");
const int processId = 2071965312;
var start = new ProcessCounterSample(TimeSpan.TicksPerSecond, new(processId, instance, 0), new(10, 7, 0, 100, 50, null));
var end = new ProcessCounterSample(2 * TimeSpan.TicksPerSecond, new(processId, instance, TimeSpan.TicksPerSecond / 2),
    new(15, 7, 2, 200, 30, null));
var result = ProcessCounterReportEvidence.Project(start, end, 2, timestamp);
var rows = result.Observations.ToDictionary(row => row.Field);
Check(result.Status == RunStatus.Partial && rows["comparableWindow"].Value is true &&
    rows["windowDuration"] is { Value: 1000m, Unit: "milliseconds" }, "Scope and elapsed monotonic time are explicit.");
Check(rows["processorTimeDelta"] is { Value: 500m, Unit: "milliseconds" } &&
    rows["machineCpuCapacityUsed"] is { Value: 25m, Unit: "percent" },
    "CPU time and normalized whole-machine usage are different observations.");
Check(rows["allDeviceReadOperations"] is { Value: 5UL, Unit: "operations" } &&
    rows["allDeviceReadBytes"] is { Value: 100UL, Unit: "bytes" } &&
    rows["allDeviceWriteOperations"] is { Value: 0UL, ValueStatus: "Present" },
    "Observed zero is present, and cumulative all-device operations and bytes have separate units.");
Check(rows["allDeviceWrittenBytes"] is { Value: null, ValueStatus: "Unresolved" } &&
    rows["allDeviceOtherBytes"] is { Value: null, ValueStatus: "Unresolved" },
    "Decreasing and missing I/O counters cannot become a zero or physical disk measurement.");
Check(ProcessCounterReportEvidence.Project(start, end, null, timestamp).Observations.Single(row =>
    row.Field == "machineCpuCapacityUsed").Value is null, "Unknown machine capacity is not replaced with one logical processor.");
var reused = ProcessCounterReportEvidence.Project(start, end with { Process = end.Process with { InstanceKey = Guid.NewGuid() } },
    2, timestamp);
Check(reused.Observations.Count == 1 && reused.Observations[0] is { Field: "comparableWindow", Value: false },
    "PID reuse never produces even a partial set of numeric deltas.");
Check(rows.Values.All(row => row.ObservedAtUtc.Offset == TimeSpan.Zero && row.ObservedAtUtc == timestamp),
    "Report observation time is UTC and not the monotonic counter clock.");

var path = Directory.CreateTempSubdirectory("emi-process-report-");
try
{
    var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", timestamp, timestamp,
        result.Status, [new(Guid.NewGuid(), new("10", "Processes and performance"), timestamp, timestamp, 0, result)]);
    ReportWriter.Write(report, path);
    var snapshot = ReportValidator.LoadSnapshot(path);
    var recovered = snapshot.Report?.Runs.SingleOrDefault()?.Result.Observations;
    Check(snapshot.Validation.Valid && recovered?.Single(row => row.Field == "allDeviceReadBytes").Value
        is JsonElement { ValueKind: JsonValueKind.Number } bytes && bytes.GetUInt64() == 100,
        "The standard report writer and validated JSON reader preserve numeric delta values.");
    string html = File.ReadAllText(Path.Combine(path.FullName, "index.html"));
    Check(html.Contains("allDeviceReadBytes", StringComparison.Ordinal) && html.Contains("Unresolved", StringComparison.Ordinal),
        "The standard HTML output retains known metrics and marks unavailable values.");
    Check(path.EnumerateFiles().All(file =>
    {
        string text = File.ReadAllText(file.FullName);
        return !text.Contains(instance.ToString(), StringComparison.Ordinal) &&
            !text.Contains(processId.ToString(System.Globalization.CultureInfo.InvariantCulture), StringComparison.Ordinal);
    }), "Report package never includes process identities from the paired samples.");
}
finally { path.Delete(recursive: true); }
Console.WriteLine($"Process counter report fixture: {checks} checks passed.");
