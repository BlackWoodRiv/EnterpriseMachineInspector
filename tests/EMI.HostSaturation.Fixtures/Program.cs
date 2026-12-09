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

var end = DateTimeOffset.UnixEpoch.AddDays(10);
var start = end.AddMinutes(-5);
var window = new EventUtcInterval(start, end);
const HostSaturationCoverage complete = HostSaturationCoverage.Complete;
var cpu = new HostCpuSaturationSample(complete, window, 75.5m);
var ram = new HostMemorySaturationSample(complete, start.AddMinutes(2).ToOffset(TimeSpan.FromHours(2)), 1000, 250);
var disk = new HostDiskSaturationSample(complete, window, 92m, 18.5m);
var policy = new HostSaturationThresholds(CpuPercent: 75.5m, MemoryPercent: 80m, DiskPercent: 90m,
    MeanDiskLatencyMilliseconds: 20m);
Collection Project(HostCpuSaturationSample c, HostMemorySaturationSample r, HostDiskSaturationSample d, HostSaturationThresholds p) =>
    HostSaturationReportEvidence.Project(window, c, r, d, p, end);
Observation Read(Collection collection, string entity, string field) =>
    collection.Observations.Single(row => row.Entity == "systemHealth.saturation." + entity && row.Field == field);

var observed = Project(cpu, ram, disk, policy);
Check(observed.Status == RunStatus.Success && Read(observed, "cpu", "meanBusy") is { Value: 75.5m, Unit: "percent" } &&
    Read(observed, "cpu", "busyAtOrAboveSuppliedThreshold").Value is true,
    "CPU usage keeps its time-window unit and exact inclusive threshold boundary.");
Check(Read(observed, "memory", "osUsableMemory") is { Value: 1000UL, Unit: "bytes" } &&
    Read(observed, "memory", "usedShareOfOsUsable") is { Value: 75m, Unit: "percent" } &&
    Read(observed, "memory", "usedAtOrAboveSuppliedThreshold").Value is false &&
    Read(observed, "memory", "capturedAtUtc").Value is DateTimeOffset captured && captured.Offset == TimeSpan.Zero,
    "RAM keeps actual bytes and an independently defined instantaneous fraction in UTC.");
Check(Read(observed, "disk", "meanBusy") is { Value: 92m, Unit: "percent" } &&
    Read(observed, "disk", "meanLatency") is { Value: 18.5m, Unit: "milliseconds" } &&
    Read(observed, "disk", "busyAtOrAboveSuppliedThreshold").Value is true &&
    Read(observed, "disk", "latencyAtOrAboveSuppliedThreshold").Value is false,
    "Disk occupancy and latency are distinct and never treated as interchangeable units.");
var partial = Project(cpu with { Window = new(start.AddMinutes(1), end) }, ram, disk, policy);
Check(partial.Status == RunStatus.Partial && Read(partial, "cpu", "coverage").Value is "Partial" &&
    Read(partial, "cpu", "meanBusy").Value is 75.5m &&
    Read(partial, "cpu", "busyAtOrAboveSuppliedThreshold").Value is null,
    "A valid short subwindow is preserved but cannot decide requested-window saturation.");
var outside = Project(cpu, ram with { CapturedAt = end }, disk with { Window = new(start.AddTicks(-1), end) }, policy);
Check(Read(outside, "memory", "coverage").Value is "OutsideWindow" && Read(outside, "memory", "availableMemory").Value is null &&
    Read(outside, "disk", "coverage").Value is "OutsideWindow" && Read(outside, "disk", "meanLatency").Value is null,
    "Outside measurements and an instant at the exact exclusive end cannot establish scoped coverage.");
var invalid = Project(cpu with { BusyPercent = 101m }, ram with { AvailableBytes = 1001 },
    new(HostSaturationCoverage.AccessDenied), policy);
Check(Read(invalid, "cpu", "coverage").Value is "Invalid" && Read(invalid, "memory", "coverage").Value is "Invalid" &&
    Read(invalid, "disk", "coverage").Value is "AccessDenied" && Read(invalid, "disk", "meanBusy").Value is null,
    "Malformed and denied measures cannot become zero or erase their different causes.");
Check(Read(Project(cpu, ram, disk, default), "cpu", "busyAtOrAboveSuppliedThreshold").Value is null &&
    Read(Project(cpu, ram, disk, default), "disk", "meanBusy").Value is 92m,
    "Measurements survive missing policy, but no threshold is invented.");

var path = Directory.CreateTempSubdirectory("emi-host-saturation-");
try
{
    var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", start, end,
        observed.Status, [new(Guid.NewGuid(), new("35", "System health"), start, end, 0, observed)]);
    ReportWriter.Write(report, path);
    var snapshot = ReportValidator.LoadSnapshot(path);
    var recovered = snapshot.Report?.Runs.SingleOrDefault()?.Result.Observations;
    Check(snapshot.Validation.Valid && recovered?.Single(item => item.Field == "meanLatency").Value is
        JsonElement { ValueKind: JsonValueKind.Number } number && number.GetDecimal() == 18.5m,
        "Validated standard JSON preserves numeric disk latency.");
    string html = File.ReadAllText(Path.Combine(path.FullName, "index.html"));
    Check(html.Contains("systemHealth.saturation.memory", StringComparison.Ordinal) &&
        html.Contains("sampleEndExclusiveUtc", StringComparison.Ordinal) &&
        html.Contains("do not establish overall host health", StringComparison.OrdinalIgnoreCase),
        "The standard HTML output retains measurement scope and does not infer general host health.");
}
finally { path.Delete(recursive: true); }
Console.WriteLine($"Scoped host saturation report fixture: {checks} checks passed.");
