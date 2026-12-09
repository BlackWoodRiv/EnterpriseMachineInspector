using System.Text;
using System.Text.Json;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Reporting;
using Format = EMI.Application.Analysis.ConfigurationArtifactFormat;

int checks = 0;
void Check(bool ok, string description)
{
    if (!ok) throw new InvalidOperationException(description);
    checks++;
}
var now = new DateTimeOffset(2026, 12, 9, 15, 0, 0, TimeSpan.Zero);
var reference = Guid.Parse("aabbccdd-ffff-4400-8800-1234567890ab");
var selection = new ConfigurationSettingSelection(reference, "SyntheticKey");
var json = new ConfigurationArtifact(1, Format.JsonSettings,
    Encoding.UTF8.GetBytes("""{"SyntheticKey":"json-canary-value","UnapprovedName":"ignored-canary-value"}"""));
var xml = new ConfigurationArtifact(2, Format.XmlAppSettings,
    Encoding.UTF8.GetBytes("""<configuration><appSettings><add key="SyntheticKey" value="xml-canary-value"/></appSettings></configuration>"""));
var approval = new ConfigurationExportApproval(now.AddMinutes(2), [selection],
    [new(1, Format.JsonSettings), new(2, Format.XmlAppSettings)]);

Collection Make(ConfigurationExportApproval? consent, params ConfigurationArtifact[] artifacts) =>
    ScopedConfigurationReport.Project(consent, [selection], [1, 2], artifacts, now);
var allowed = Make(approval, json, xml);
Observation Field(Collection result, string name) => result.Observations.Single(item => item.Field == name);
Check(allowed.Status == RunStatus.Success && Field(allowed, "presenceOutcome").Value is "Present" &&
    Field(allowed, "resolutionPriority").Value is 2 && allowed.Observations.Count == 4,
    "Approved XML overrides approved JSON as presence evidence, with no effective value.");
Check(Make(null, json, xml).Observations.Count == 0 &&
    Make(approval with { ExpiresAt = now }, json, xml).ErrorCode == "ConfigurationExportNotApproved",
    "Missing or expired authorization suppresses results.");
var wrongSelection = ScopedConfigurationReport.Project(approval, [selection with { SettingPath = "OtherPath" }],
    [1, 2], [json, xml], now);
Check(wrongSelection.Status == RunStatus.Skipped && wrongSelection.Observations.Count == 0 &&
    Make(approval, xml with { Format = Format.JsonSettings }).Status == RunStatus.Skipped,
    "Approvals bind the exact key path and priority-format mapping.");
Check(Make(approval, json).Status == RunStatus.Partial &&
    Field(Make(approval, json), "presenceOutcome").Value is "Unknown",
    "Unobserved higher priority does not fall through to a lower source.");
var malformed = Make(approval, json, xml with { Bytes = Encoding.UTF8.GetBytes("<configuration>") });
Check(malformed.Status == RunStatus.Partial && Field(malformed, "presenceOutcome").Value is "Unknown" &&
    Field(malformed, "resolutionPriority").Value is 2,
    "Malformed higher-priority evidence does not establish a lower result.");
Check(Make(approval, json, json, xml).ErrorCode == "InvalidConfigurationExportEvidence",
    "Duplicate artifacts do not silently overwrite evidence.");

var bundleReport = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now,
    RunStatus.Success, [new(Guid.NewGuid(), new("13", "Application configuration"), now, now, 0, allowed)]);
var folder = Directory.CreateTempSubdirectory("emi-configuration-presence-");
try
{
    ReportWriter.Write(bundleReport, folder);
    var bundle = ReportValidator.LoadSnapshot(folder);
    string html = File.ReadAllText(Path.Combine(folder.FullName, "index.html"));
    string exported = JsonSerializer.Serialize(bundle.Report, ReportWriter.Json);
    Check(bundle is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
        html.Contains("presenceOutcome", StringComparison.Ordinal) &&
        exported.Contains(reference.ToString("N"), StringComparison.Ordinal) &&
        new[] { "SyntheticKey", "UnapprovedName", "json-canary-value", "xml-canary-value", "ignored-canary-value" }
            .All(denied => !html.Contains(denied, StringComparison.Ordinal) && !exported.Contains(denied, StringComparison.Ordinal)),
        "The authorized standard JSON and HTML export only opaque references and scoped statuses, never keys or values.");
}
finally { folder.Delete(recursive: true); }

var scope = Guid.NewGuid();
var sourceId = Guid.NewGuid();
var token = Guid.NewGuid();
var bindingId = Guid.NewGuid();
var verifiedId = Guid.NewGuid();
var template = new ScopedFlagDeclaration(scope, sourceId, SubstitutionToken: token);
var binding = new ScopedFlagBinding(scope, token, bindingId, false);
var verification = new ScopedFlagVerification(scope, sourceId, verifiedId, false);
Collection Flag(ScopedFlagDeclaration declaration, ScopedFlagBinding[] bindings, ScopedFlagVerification? checkedBy = null) =>
    ScopedConfigurationFlagResolution.Project(declaration, bindings, checkedBy, now);
var literal = Flag(new(scope, sourceId, ConfiguredValue: true), []);
var inferred = Flag(template, [binding]);
var verified = Flag(template, [binding], verification);
Check(Field(literal, "resolutionProvenance").Value is "Configured" &&
    Field(inferred, "resolutionProvenance").Value is "Inferred" &&
    Field(verified, "resolutionProvenance").Value is "Verified" &&
    Field(inferred, "hasResolvedValue").Value is true,
    "Literal, bounded substitution and independent verification stay distinct, even for a resolved false flag.");
var conflict = Flag(template, [binding], verification with { Value = true });
var absent = Flag(template, [binding with { Token = Guid.NewGuid() }]);
Check(conflict.Status == RunStatus.Partial && Field(conflict, "resolutionProvenance").Value is "Conflicting" &&
    absent.Status == RunStatus.Partial && Field(absent, "resolutionProvenance").Value is "Unavailable" &&
    Field(absent, "hasResolvedValue").Value is false, "Conflicting and missing substitutions are not reported as resolved.");
bool rejected = false;
try { Flag(template, [binding with { ScopeId = Guid.NewGuid() }]); }
catch (ArgumentException) { rejected = true; }
Check(rejected, "Cross-scope substitution evidence is rejected.");
Check(Flag(new(scope, sourceId, ConfiguredValue: false), []).Observations.SequenceEqual(literal.Observations) &&
    Flag(template, [binding with { Value = true }]).Observations.SequenceEqual(inferred.Observations),
    "Opposite underlying values yield identical provenance-only observations.");

var flagReport = bundleReport with { Runs = [bundleReport.Runs[0] with { Result = verified }] };
var flagFolder = Directory.CreateTempSubdirectory("emi-flag-provenance-");
try
{
    ReportWriter.Write(flagReport, flagFolder);
    var snapshot = ReportValidator.LoadSnapshot(flagFolder);
    string html = File.ReadAllText(Path.Combine(flagFolder.FullName, "index.html"));
    string exported = JsonSerializer.Serialize(snapshot.Report, ReportWriter.Json);
    Check(snapshot is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
        html.Contains("Verified", StringComparison.Ordinal) &&
        new[] {scope, sourceId, token, bindingId, verifiedId}.All(id =>
            !html.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase) &&
            !exported.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase)),
        "Validated JSON and HTML export provenance without scope, binding or verification identifiers.");
}
finally { flagFolder.Delete(recursive: true); }
Console.WriteLine($"Scoped configuration report: {checks} checks passed.");
