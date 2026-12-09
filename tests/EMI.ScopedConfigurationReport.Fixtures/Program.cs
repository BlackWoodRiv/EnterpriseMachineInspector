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
    Field(allowed, "resolutionPriority").Value is 2 && allowed.Observations.Count == 6,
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
Check(allowed.Observations.Where(row => row.Field.StartsWith("scopePresence.", StringComparison.Ordinal))
    .Select(row => row.Field).SequenceEqual(["scopePresence.2", "scopePresence.1"]) &&
    Field(Make(approval, json), "scopePresence.2").Value is "Unobserved" &&
    Field(Make(approval, json), "scopePresence.1").Value is "ObservedPresent",
    "The report preserves the ordered chain and independent per-scope coverage.");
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

var configRoot = Guid.NewGuid();
var emptyRoot = Guid.NewGuid();
var foreignRoot = Guid.NewGuid();
var knownConfig = Guid.NewGuid();
var unknownConfig = Guid.NewGuid();
var conflictingConfig = Guid.NewGuid();
var conflictingOwnerConfig = Guid.NewGuid();
var foreignConfig = Guid.NewGuid();
var owner = Guid.NewGuid();
var otherOwner = Guid.NewGuid();
TypedConfigurationSourceClaim Source(Guid root, Guid key, Guid? id, ConfigurationSourceFamily family) =>
    new(new(root, key, id), family);
TypedConfigurationSourceClaim[] claims =
[
    Source(configRoot, knownConfig, owner, ConfigurationSourceFamily.DotNet),
    Source(configRoot, knownConfig, owner, ConfigurationSourceFamily.DotNet),
    Source(configRoot, unknownConfig, owner, ConfigurationSourceFamily.Node),
    Source(configRoot, unknownConfig, null, ConfigurationSourceFamily.Node),
    Source(configRoot, conflictingConfig, owner, ConfigurationSourceFamily.DotNet),
    Source(configRoot, conflictingConfig, owner, ConfigurationSourceFamily.Hosting),
    Source(configRoot, conflictingOwnerConfig, owner, ConfigurationSourceFamily.Java),
    Source(configRoot, conflictingOwnerConfig, otherOwner, ConfigurationSourceFamily.Java),
    Source(foreignRoot, foreignConfig, owner, ConfigurationSourceFamily.Php)
];
var ownership = ConfigurationSourceOwnership.Project([configRoot, emptyRoot], claims, now);
Observation Ownership(Guid item, string field) => ownership.Observations.Single(row =>
    row.Entity.EndsWith(item.ToString("N"), StringComparison.Ordinal) && row.Field == field);
Check(ownership.Status == RunStatus.Partial && ownership.Observations.Count == 15 &&
    Ownership(knownConfig, "ownershipState").Value is "Owned" &&
    Equals(Ownership(knownConfig, "opaqueOwnerReference").Value, owner.ToString("N")) &&
    Field(ownership, "rootsWithoutSourceEvidence").Value is 1 &&
    Field(ownership, "excludedClaimCount").Value is 1,
    "Same owner claims deduplicate within one root, and an unobserved root is not reported empty.");
Check(Ownership(unknownConfig, "ownershipState").Value is "Unresolved" &&
    Ownership(unknownConfig, "opaqueOwnerReference").Value is null &&
    Ownership(conflictingConfig, "sourceFamily").Value is null &&
    Ownership(conflictingConfig, "ownershipState").Value is "Ambiguous" &&
    Ownership(conflictingOwnerConfig, "ownershipState").Value is "Ambiguous" &&
    Ownership(conflictingOwnerConfig, "opaqueOwnerReference").Value is null,
    "Incomplete and conflicting attribution cannot claim ownership.");
Check(ConfigurationSourceOwnership.Project([emptyRoot, configRoot], claims.Reverse().ToArray(), now)
    .Observations.SequenceEqual(ownership.Observations) &&
    ConfigurationSourceOwnership.Project([Guid.Empty], claims, now).Status == RunStatus.Skipped,
    "Output ordering is deterministic and invalid scopes produce no claims.");
Check(ConfigurationSourceOwnership.Project([configRoot], Enumerable.Repeat(claims[0],
        ConfigurationSourceOwnership.MaximumClaims + 1).ToArray(), now).ErrorCode == "ConfigurationOwnershipLimitExceeded",
    "Excessive evidence fails closed.");

var ownershipReport = bundleReport with { Runs = [bundleReport.Runs[0] with { Result = ownership }], Status = RunStatus.Partial };
var ownershipFolder = Directory.CreateTempSubdirectory("emi-configuration-ownership-");
try
{
    ReportWriter.Write(ownershipReport, ownershipFolder);
    var snapshot = ReportValidator.LoadSnapshot(ownershipFolder);
    string html = File.ReadAllText(Path.Combine(ownershipFolder.FullName, "index.html"));
    string exported = JsonSerializer.Serialize(snapshot.Report, ReportWriter.Json);
    Check(snapshot is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
        html.Contains("ownershipState", StringComparison.Ordinal) &&
        new[] { foreignRoot, foreignConfig, otherOwner }.All(id =>
            !html.Contains(id.ToString("N"), StringComparison.OrdinalIgnoreCase) &&
            !exported.Contains(id.ToString("N"), StringComparison.OrdinalIgnoreCase)),
        "Authorized opaque ownership evidence survives HTML and JSON; unapproved and ambiguous identifiers do not.");
}
finally { ownershipFolder.Delete(recursive: true); }
var yamlArtifact = new ConfigurationArtifact(2, Format.YamlMappingSettings,
    Encoding.UTF8.GetBytes("SyntheticKey: yaml-fixture-canary"));
var yamlConsent = approval with
    { Sources = [new(1, Format.JsonSettings), new(2, Format.YamlMappingSettings)] };
var yamlReport = Make(yamlConsent, json, yamlArtifact);
Check(Field(yamlReport, "resolutionPriority").Value is 2 &&
    Field(yamlReport, "scopePresence.2").Value is "ObservedPresent" &&
    !JsonSerializer.Serialize(yamlReport, ReportWriter.Json).Contains("yaml-fixture-canary", StringComparison.Ordinal),
    "A newly approved format appears in the ordered report chain without source content.");
Console.WriteLine($"Scoped configuration report: {checks} checks passed.");
