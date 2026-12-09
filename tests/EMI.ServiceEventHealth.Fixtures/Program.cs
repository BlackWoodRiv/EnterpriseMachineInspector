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

const string serviceCanary = "EMI_SYN_REQUIRED_SERVICE_26AD";
const long recordCanary = 942865718377;
var scope = Guid.Parse("015f5e99-1449-4c90-87a3-e54b14093272");
var from = DateTimeOffset.UnixEpoch.AddDays(10);
var to = from.AddHours(1);
var window = new EventUtcInterval(from, to);
var halfHour = TimeSpan.FromMinutes(30);
var source = new EventTrendSource(scope, EventTrendCoverage.Complete, window,
    WindowsEventLevels.Critical | WindowsEventLevels.Error);
var running = new Observation(serviceCanary, "state", "Running", "Supplied service evidence", from);
var stopped = running with { Value = "Stopped" };
var critical = new EventTrendObservation(scope, new(recordCanary, 300, 1, from.AddMinutes(40)));
ScopedServiceEventHealthResult Evaluate(IReadOnlyList<Observation>? services, EventTrendSource observedSource,
    params EventTrendObservation[] events) =>
    ScopedServiceEventHealth.Assess(window, halfHour, [serviceCanary], services, [observedSource], events);

var clear = Evaluate([running], source);
Check(clear is { State: ScopedServiceEventState.NoIndicatorsInScopedWindow, ServiceCoverageComplete: true,
    EventCoverageComplete: true, CriticalOrErrorSourceBuckets: 0, ComparableTrendSteps: 1, IncreasedCriticalOrErrorSteps: 0 },
    "No indicators requires both completely covered scoped inputs, not an unrestricted health conclusion.");
var both = Evaluate([stopped], source, critical);
Check(both is { State: ScopedServiceEventState.IndicatorsObserved, NonRunningServices: 1,
    CriticalOrErrorSourceBuckets: 1, IncreasedCriticalOrErrorSteps: 1, BothServiceAndEventIndicators: true },
    "A known service indicator and increasing adverse trend are represented as co-observation only.");
var denied = source with { Coverage = EventTrendCoverage.AccessDenied, Evaluated = null };
Check(Evaluate([running], denied) is { State: ScopedServiceEventState.Indeterminate, EventCoverageComplete: false,
        CriticalOrErrorSourceBuckets: null } &&
    Evaluate([stopped], denied).State == ScopedServiceEventState.IndicatorsObserved,
    "Denied event coverage cannot establish zero, but it does not erase a known nonrunning service.");
Check(Evaluate(null, source) is { State: ScopedServiceEventState.Indeterminate, RunningServices: null } &&
    Evaluate([], source) is { State: ScopedServiceEventState.Indeterminate, UncertainServices: 1 } &&
    Evaluate([running with { ObservedAtUtc = to }], source).UncertainServices == 1,
    "Unprovided, empty and out-of-window service observations do not imply healthy services.");
Check(Evaluate([running], source with { Levels = WindowsEventLevels.Warning }) is
    { State: ScopedServiceEventState.Indeterminate, EventCoverageComplete: false, CriticalOrErrorSourceBuckets: null },
    "Different level coverage cannot establish absence of critical or error signals.");
var partial = source with { Coverage = EventTrendCoverage.Partial, Evaluated = new(from.AddMinutes(30), to) };
Check(Evaluate([running], partial, critical) is { State: ScopedServiceEventState.IndicatorsObserved,
    EventCoverageComplete: false, CriticalOrErrorSourceBuckets: 1, ComparableTrendSteps: null },
    "Known positives survive a partial sample, but no trend step is inferred across the gap.");
Check(Evaluate([running], source, critical with { Scope = Guid.NewGuid() }) is
    { State: ScopedServiceEventState.Indeterminate, EventCoverageComplete: false },
    "Invalid out-of-scope events cannot establish a clear health window.");
var projected = ScopedServiceEventHealth.Project(both, to);
Check(projected.Status == RunStatus.Success && projected.Observations.Any(row =>
    row is { Field: "bothServiceAndEventIndicators", Value: true }),
    "Projection carries co-observation independently from coverage and does not call it causation.");

var path = Directory.CreateTempSubdirectory("emi-scoped-health-");
try
{
    var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", from, to,
        projected.Status, [new(Guid.NewGuid(), new("35", "System health"), from, to, 0, projected)]);
    ReportWriter.Write(report, path);
    var snapshot = ReportValidator.LoadSnapshot(path);
    var recovered = snapshot.Report?.Runs.SingleOrDefault()?.Result.Observations;
    Check(snapshot.Validation.Valid && recovered?.Single(row => row.Field == "increasedCriticalOrErrorSteps").Value is
        JsonElement { ValueKind: JsonValueKind.Number } number && number.GetInt32() == 1,
        "Validated standard JSON preserves the trend result.");
    string html = File.ReadAllText(Path.Combine(path.FullName, "index.html"));
    Check(html.Contains("does not establish causation", StringComparison.Ordinal) &&
        html.Contains("eventCoverageComplete", StringComparison.Ordinal), "Standard HTML retains explicit coverage and inference boundaries.");
    Check(path.EnumerateFiles().All(file =>
    {
        string text = File.ReadAllText(file.FullName);
        return new[] { serviceCanary, scope.ToString(), recordCanary.ToString(System.Globalization.CultureInfo.InvariantCulture) }
            .All(canary => !text.Contains(canary, StringComparison.Ordinal));
    }), "No service, scope or record identity is exported in the aggregate report.");
}
finally { path.Delete(recursive: true); }
Console.WriteLine($"Scoped service and event health report fixture: {checks} checks passed.");
