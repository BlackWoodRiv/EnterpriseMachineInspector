using System.Text;
using System.Text.Json;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Reporting;

int checks = 0;
void Check(bool ok, string description)
{
    if (!ok) throw new InvalidOperationException(description);
    checks++;
}
var now = new DateTimeOffset(2026, 12, 9, 15, 0, 0, TimeSpan.Zero);
var first = new ApplicationLogWindowScope(Guid.NewGuid(), Guid.NewGuid(), now.AddMinutes(-60), now.AddMinutes(-20));
var second = new ApplicationLogWindowScope(Guid.NewGuid(), Guid.NewGuid(),
    now.AddMinutes(-30).ToOffset(TimeSpan.FromHours(2)), now.AddMinutes(-10));
var third = new ApplicationLogWindowScope(Guid.NewGuid(), Guid.NewGuid(), now.AddMinutes(-10), now);
var sameApplication = first with { Slot = Guid.NewGuid() };
var missing = first with { Slot = Guid.NewGuid(), Application = Guid.NewGuid() };
const string canary = "EMI_SYNTH_CORRELATION_PAYLOAD";
var json = new LogSegmentInput(LogSegmentFormat.JsonLines, Encoding.UTF8.GetBytes($"{{\"note\":\"{canary}\"}}\n"));
var empty = new LogSegmentInput(LogSegmentFormat.JsonLines, ReadOnlyMemory<byte>.Empty);
var a = new ApplicationLogWindowInput(first, json);
var b = new ApplicationLogWindowInput(second, json);
Collection Make(ApplicationLogWindowScope[] scopes, ApplicationLogWindowInput[] inputs,
    LogSegmentBudget? budget = null) => CorrelatedApplicationLogWindows.Project(scopes, inputs, budget ?? new(1024, 8), now);
Observation Field(Collection result, string name) => result.Observations.Single(item => item.Field == name);
Observation Window(Collection result, ApplicationLogWindowScope scope, string name) =>
    result.Observations.Single(item => item.Entity == $"log.window.{scope.Slot:N}" && item.Field == name);

var main = Make([first, second, third], [a, b, a, new(third, empty)]);
Check(main.Status == RunStatus.Success && Field(main, "overlapCount").Value is 1 &&
    Field(main, "duplicateInputsSuppressed").Value is 1, "Duplicates and touching edges cannot create overlaps.");
Check(Field(main, "overlapStartUtc").Value is DateTimeOffset start && start == now.AddMinutes(-30) &&
    start.Offset == TimeSpan.Zero && Field(main, "overlapEndUtc").Value is DateTimeOffset end &&
    end == now.AddMinutes(-20), "Exact clipped UTC bounds survive mixed offsets.");
Check(Window(main, third, "observedWindowRecords").Value is 0 &&
    Window(main, first, "observedWindowRecords").Value is 1, "Counts represent whole windows and observed empty is zero.");
Check(Field(Make([first, sameApplication], [a, new(sameApplication, json)]), "overlapCount").Value is 0,
    "Same application windows are not counted as cross-application correlations.");

var partial = Make([first, second, missing],
    [a, b, a with { Segment = empty }, new(second with { End = now }, json)]);
Check(partial.Status == RunStatus.Partial &&
    Window(partial, first, "windowCoverage").Value is "Ambiguous" &&
    Window(partial, missing, "windowCoverage").Value is "Unobserved" &&
    Window(partial, missing, "observedWindowRecords").Value is null &&
    Field(partial, "outOfScopeInputCount").Value is 1 &&
    Field(partial, "overlapCount").Value is 0,
    "Conflicting, missing and out-of-scope evidence cannot be presented as complete.");
Check(Make([first, second], [a, b], new(json.Bytes.Length, 8)).ErrorCode == "LogWindowByteLimitExceeded" &&
    Make([first, first], [a]).ErrorCode == "InvalidLogWindowScope", "Full input budget and exact scope are enforced.");
Check(Make([first, second, third], [new(third, empty), a, b, a]).Observations.SequenceEqual(main.Observations),
    "Deterministic output is independent of valid input order.");

var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now,
    main.Status, [new(Guid.NewGuid(), new("16", "Application logs"), now, now, 0, main)]);
var folder = Directory.CreateTempSubdirectory("emi-log-overlap-");
try
{
    ReportWriter.Write(report, folder);
    var snapshot = ReportValidator.LoadSnapshot(folder);
    string html = File.ReadAllText(Path.Combine(folder.FullName, "index.html"));
    string exported = JsonSerializer.Serialize(snapshot.Report, ReportWriter.Json);
    Check(snapshot is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
        html.Contains("overlapStartUtc", StringComparison.Ordinal) && html.Contains("not the overlap or causation", StringComparison.Ordinal) &&
        !html.Contains(canary, StringComparison.Ordinal) && !exported.Contains(canary, StringComparison.Ordinal),
        "The standard report preserves overlap provenance but excludes payload and causality claims.");
}
finally { folder.Delete(recursive: true); }
Console.WriteLine($"Correlated application log windows: {checks} checks passed.");
