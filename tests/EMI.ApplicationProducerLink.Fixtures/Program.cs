using System.Text;
using System.Text.Json;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Reporting;
using Role = EMI.Application.Analysis.ApplicationEvidenceRole;

int checks = 0;
void Check(bool ok, string description)
{
    if (!ok) throw new InvalidOperationException(description);
    checks++;
}
var now = new DateTimeOffset(2026, 12, 9, 15, 0, 0, TimeSpan.Zero);
var scope = Guid.NewGuid();
var hostKey = Guid.NewGuid();
var processKey = Guid.NewGuid();
var configKey = Guid.NewGuid();
const string identity = "EMI_SYNTH_APPROVED_APP";
const string settingName = "EMI_SYNTH_SETTING";
var appMetadata = StaticApplicationMetadataReport.Project(new(identity, "1.0", DeclaredApplicationRuntime.DotNet, "10.0"),
    ReadOnlyMemory<byte>.Empty, [], now);
var app = new ApprovedApplicationProducerReferences(scope, Guid.NewGuid(), Guid.NewGuid(),
    hostKey, processKey, configKey, appMetadata);
var host = new ApprovedApplicationProducerEvidence(scope, Role.Host, hostKey, Guid.NewGuid(), Guid.NewGuid(),
    IisPoolLifecycleReportEvidence.Project(new(IisAutoStartDeclaration.Disabled, TimeSpan.Zero), [], now, TimeSpan.Zero));
var instance = Guid.NewGuid();
var start = new ProcessCounterSample(0, new(1, instance, 0), new(0, 0, 0, 0, 0, 0));
var end = new ProcessCounterSample(TimeSpan.TicksPerSecond, new(1, instance, 1_000), new(1, 0, 0, 100, 0, 0));
var process = new ApprovedApplicationProducerEvidence(scope, Role.Process, processKey, Guid.NewGuid(), Guid.NewGuid(),
    ProcessCounterReportEvidence.Project(start, end, 2, now));
var reference = new ConfigurationSettingSelection(Guid.NewGuid(), settingName);
var configuration = new ApprovedApplicationProducerEvidence(scope, Role.Configuration, configKey, Guid.NewGuid(),
    Guid.NewGuid(), ScopedConfigurationReport.Project(new(now.AddMinutes(1), [reference],
        [new(1, ConfigurationArtifactFormat.JsonSettings)]), [reference], [1],
        [new(1, ConfigurationArtifactFormat.JsonSettings, Encoding.UTF8.GetBytes(
            $"{{\"{settingName}\":\"EMI_SYNTH_SETTING_VALUE\"}}"))], now), reference.Reference);
Collection Make(ApprovedApplicationProducerReferences selected, params ApprovedApplicationProducerEvidence[] sources) =>
    ApprovedApplicationProducerLink.Project(scope, selected, sources, now.AddMinutes(-1), now);
Observation Field(Collection output, Role role, string name) =>
    output.Observations.Single(item => item.Entity.EndsWith("/" + role, StringComparison.Ordinal) && item.Field == name);

var linked = Make(app, host, process, configuration);
Check(linked.Status == RunStatus.Success && Enum.GetValues<Role>().All(role =>
    Field(linked, role, "correlationState") is { Value: "Correlated", EvidenceType: "Inferred", Confidence: "Low" }),
    "Actual portable application, IIS, process and configuration producers feed each typed correlation role.");
Check(Equals(Field(linked, Role.Host, "inferredTargetId").Value, host.Target.ToString("N")) &&
    Equals(Field(linked, Role.Process, "targetEvidenceId.01").Value, process.Evidence.ToString("N")) &&
    Equals(Field(linked, Role.Configuration, "inferredTargetId").Value, configuration.Target.ToString("N")),
    "The bridge preserves only approved exact role and evidence references.");
var incorrectScope = host with { Scope = Guid.NewGuid() };
var wrongSetting = configuration with { ConfigurationReference = Guid.NewGuid() };
var stale = process with { NormalizedOutput = process.NormalizedOutput with
    { Observations = process.NormalizedOutput.Observations.Select(o => o with { ObservedAtUtc = now.AddMinutes(-2) }).ToArray() } };
var unresolved = Make(app, incorrectScope, stale, wrongSetting);
Check(unresolved.Status == RunStatus.Partial && Enum.GetValues<Role>()
    .All(role => Field(unresolved, role, "correlationState").Value is "Unresolved"),
    "A foreign scope, stale observation or different setting is not a link.");
var ambiguous = Make(app, host, host with { Target = Guid.NewGuid(), Evidence = Guid.NewGuid() }, process, configuration);
Check(Field(ambiguous, Role.Host, "correlationState").Value is "Ambiguous" &&
    Field(ambiguous, Role.Host, "inferredTargetId").Value is null,
    "Conflicting authorized producer reports remain ambiguous.");
Check(Make(app with { ApplicationMetadata = appMetadata with { Observations = [] } }, host).ErrorCode ==
    "ApplicationIdentityNotObserved" && Make(app with { Scope = Guid.NewGuid() }, host).ErrorCode ==
    "ApplicationProducerScopeNotApproved", "Unapproved or unidentified application anchors never receive links.");

var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, linked.Status,
    [new(Guid.NewGuid(), new("33", "Dependency graph"), now, now, 0, linked)]);
var dir = Directory.CreateTempSubdirectory("emi-approved-producer-link-");
try
{
    ReportWriter.Write(report, dir);
    var snapshot = ReportValidator.LoadSnapshot(dir);
    string html = File.ReadAllText(Path.Combine(dir.FullName, "index.html"));
    string exported = JsonSerializer.Serialize(snapshot.Report, ReportWriter.Json);
    Check(snapshot is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
        html.Contains("inferredTargetId", StringComparison.Ordinal) &&
        new[] {identity, settingName, scope.ToString("N"), reference.Reference.ToString("N")}.All(fragment =>
            !html.Contains(fragment, StringComparison.Ordinal) && !exported.Contains(fragment, StringComparison.Ordinal)),
        "Validated standard reports retain opaque relationship provenance, not producer data or approvals.");
}
finally { dir.Delete(recursive: true); }
Console.WriteLine($"Normalized application producer links: {checks} checks passed.");
