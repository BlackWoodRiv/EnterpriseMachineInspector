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
var maxAge = TimeSpan.FromMinutes(2);
var config = new IisPoolLifecycleConfiguration(IisAutoStartDeclaration.Enabled, TimeSpan.FromSeconds(90.5));
var stopped = new IisPoolRuntimeObservation(now.ToOffset(TimeSpan.FromHours(2)), IisPoolRuntimeState.Stopped,
    IisWorkerSample.NoWorkerObserved);
Observation Read(Collection collection, string field) => collection.Observations.Single(row => row.Field == field);
Collection Project(params IisPoolRuntimeObservation[] observations) =>
    IisPoolLifecycleReportEvidence.Project(config, observations, now, maxAge);

var known = Project(stopped);
Check(known.Status == RunStatus.Partial && Read(known, "autoStartConfigured") is { Value: true, EvidenceType: "Configured" } &&
    Read(known, "poolStateObserved").Value is "Stopped" && Read(known, "workerObserved").Value is false,
    "Auto-start does not override separately observed stopped state or absent workers.");
Check(Read(known, "periodicRecycleInterval") is { Value: 90.5m, Unit: "seconds" } &&
    Read(known, "periodicRecycleConfigured").Value is true &&
    Read(known, "sampledAtUtc").Value is DateTimeOffset captured && captured == now && captured.Offset == TimeSpan.Zero,
    "Subsecond recycling interval and exact UTC observation time are kept independently.");
var missing = Project();
Check(Read(missing, "runtimeCoverage").Value is "Missing" && Read(missing, "workerObserved").Value is null &&
    Read(missing, "poolStateObserved").Value is null && Read(missing, "autoStartConfigured").Value is true,
    "Missing runtime is not a negative observation and does not erase the configuration.");
var outOfWindow = Project(stopped with { ObservedAt = now - maxAge - TimeSpan.FromTicks(1) },
    stopped with { ObservedAt = now.AddTicks(1) });
Check(Read(outOfWindow, "runtimeCoverage").Value is "OutOfWindow" && Read(outOfWindow, "workerObserved").Value is null &&
    Read(outOfWindow, "hasOldObservation").Value is true && Read(outOfWindow, "hasFutureObservation").Value is true,
    "Old and future evidence do not provide a current worker state.");
var conflict = Project(stopped, stopped with { Worker = IisWorkerSample.RunningObserved });
Check(Read(conflict, "workerObserved").Value is null && Read(conflict, "workerConflict").Value is true &&
    Read(conflict, "poolStateObserved").Value is "Stopped" && Read(conflict, "poolStateConflict").Value is false,
    "A conflicting worker observation does not erase independently consistent pool state.");
Check(Read(Project(stopped with { Worker = IisWorkerSample.Unavailable }), "workerEvidence").Value is "Unavailable" &&
    Read(Project(stopped with { Worker = IisWorkerSample.Unavailable }), "workerObserved").Value is null,
    "An unavailable worker sample is not interpreted as no worker.");
var disabled = IisPoolLifecycleReportEvidence.Project(config with { PeriodicRecycleInterval = TimeSpan.Zero }, [], now, maxAge);
var unknown = IisPoolLifecycleReportEvidence.Project(config with { PeriodicRecycleInterval = null }, [], now, maxAge);
Check(Read(disabled, "periodicRecycleConfigured").Value is false && Read(disabled, "periodicRecycleInterval").Value is 0m &&
    Read(unknown, "periodicRecycleConfigured").Value is null, "An explicitly disabled periodic interval is not unknown.");

var path = Directory.CreateTempSubdirectory("emi-iis-pool-report-");
try
{
    var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now,
        known.Status, [new(Guid.NewGuid(), new("11", "IIS"), now, now, 0, known)]);
    ReportWriter.Write(report, path);
    var snapshot = ReportValidator.LoadSnapshot(path);
    var recovered = snapshot.Report?.Runs.SingleOrDefault()?.Result.Observations;
    Check(snapshot.Validation.Valid && recovered?.Single(row => row.Field == "periodicRecycleInterval").Value is
        JsonElement { ValueKind: JsonValueKind.Number } number && number.GetDecimal() == 90.5m,
        "Validated standard JSON preserves the exact configured interval.");
    string html = File.ReadAllText(Path.Combine(path.FullName, "index.html"));
    Check(html.Contains("iis.pool.configuration", StringComparison.Ordinal) && html.Contains("iis.pool.runtime", StringComparison.Ordinal) &&
        html.Contains("not proof", StringComparison.OrdinalIgnoreCase),
        "The standard HTML output separates declared and observed evidence without calling it site health.");
}
finally { path.Delete(recursive: true); }
Console.WriteLine($"IIS pool lifecycle report fixture: {checks} checks passed.");
