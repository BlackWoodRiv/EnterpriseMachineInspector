using System.Text.Json;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Reporting;
using Family = EMI.Application.Analysis.DependencyEvidenceFamily;

int checks = 0;
void Check(bool ok, string description)
{
    if (!ok) throw new InvalidOperationException(description);
    checks++;
}
var now = new DateTimeOffset(2026, 12, 9, 15, 0, 0, TimeSpan.Zero);
var scope = Guid.NewGuid();
var app = Guid.NewGuid();
var key = Guid.NewGuid();
var start = now.AddMinutes(-30);
var end = now.AddMinutes(-5);
var refs = Enum.GetValues<Family>().Select(f => new DependencyReference(scope, app, key, f, Guid.NewGuid(),
    start.ToOffset(TimeSpan.FromHours(2)), end)).ToArray();
DependencyEvidenceCandidate Candidate(Family f) => new(scope, key, Guid.NewGuid(), f, Guid.NewGuid(), end);
var records = Enum.GetValues<Family>().Select(Candidate).ToArray();
Collection Make(DependencyReference[] refs, DependencyEvidenceCandidate[] rows) =>
    TypedDependencyRelationshipReport.Project(scope, refs, rows, now);
Observation Field(Collection result, Family family, string name) =>
    result.Observations.Single(item => item.Entity.Contains("." + family + ".", StringComparison.Ordinal) && item.Field == name);

var full = Make(refs, records);
Check(full.Status == RunStatus.Success && Field(full, Family.Database, "relationKind").Value is "UsesConfigured" &&
    Field(full, Family.Package, "relationKind").Value is "DependsOnPackage" &&
    Field(full, Family.Certificate, "relationKind").Value is "HasCertificate" &&
    Field(full, Family.Diagnostic, "relationKind") is { Value: "RelatedEvent", Confidence: "Low" },
    "Family-specific evidence joins independently; diagnostics stay low-confidence.");
Check(Field(full, Family.Package, "windowStartUtc").Value is DateTimeOffset time && time == start &&
    time.Offset == TimeSpan.Zero &&
    Equals(Field(full, Family.Package, "referenceEvidence").Value, refs[(int)Family.Package].Evidence.ToString("N")) &&
    Equals(Field(full, Family.Package, "targetEvidence.01").Value, records[(int)Family.Package].Evidence.ToString("N")),
    "Both sources and the bounded observation window remain traceable.");
var alt = Candidate(Family.Package);
var cross = Candidate(Family.Database) with { Scope = Guid.NewGuid() };
var expired = records[(int)Family.Database] with { ObservedAt = start.AddTicks(-1) };
var partial = Make(refs, [alt, cross, expired, records[(int)Family.Package], records[(int)Family.Diagnostic]]);
Check(partial.Status == RunStatus.Partial &&
    Field(partial, Family.Package, "relationState").Value is "Ambiguous" &&
    Field(partial, Family.Package, "targetReference").Value is null &&
    Field(partial, Family.Database, "relationState").Value is "Unresolved" &&
    Field(partial, Family.Certificate, "relationState").Value is "Unresolved",
    "Conflicting, cross-scope, expired and absent inputs cannot become confirmed links.");
Check(Make(refs.Reverse().ToArray(), records.Concat(records).Reverse().ToArray()).Observations
    .Select(row => JsonSerializer.Serialize(row)).SequenceEqual(full.Observations.Select(row => JsonSerializer.Serialize(row))),
    "Duplicate candidate rows do not inflate provenance, and order is deterministic.");
var package = records[(int)Family.Package];
var capped = Make(refs, records.Concat(Enumerable.Range(0, 17)
    .Select(_ => package with { Evidence = Guid.NewGuid() })).ToArray());
Check(capped.Status == RunStatus.Partial && Field(capped, Family.Package, "targetEvidenceCount") is
    { Value: 18, ValueStatus: "Truncated", Confidence: "Low" } &&
    capped.Observations.Count(o => o.Entity.Contains(".Package.", StringComparison.Ordinal) &&
        o.Field.StartsWith("targetEvidence.", StringComparison.Ordinal)) == 16,
    "Provenance is bounded and lost coverage cannot masquerade as complete.");
Check(Make([refs[0], refs[0]], records).ErrorCode == "InvalidDependencyReference" &&
    TypedDependencyRelationshipReport.Project(Guid.Empty, refs, records, now).ErrorCode == "DependencyScopeNotApproved",
    "Duplicate claims and unapproved scopes fail closed.");

var invalidOutput = Make(refs, records.Append(records[0] with { Evidence = Guid.Empty }).ToArray());
Check(invalidOutput.Status == RunStatus.Partial &&
    invalidOutput.Observations.Any(o => o is { Field: "invalidScopedCandidateCount", Value: 1 }),
    "Rejected in-scope malformed candidates downgrade completeness rather than disappearing silently.");

var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now,
    partial.Status, [new(Guid.NewGuid(), new("33", "Dependency graph"), now, now, 0, partial)]);
var folder = Directory.CreateTempSubdirectory("emi-dependent-evidence-");
try
{
    ReportWriter.Write(report, folder);
    var snapshot = ReportValidator.LoadSnapshot(folder);
    string html = File.ReadAllText(Path.Combine(folder.FullName, "index.html"));
    string exported = JsonSerializer.Serialize(snapshot.Report, ReportWriter.Json);
    Check(snapshot is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
        html.Contains("Ambiguous", StringComparison.Ordinal) &&
        html.Contains("not live connectivity", StringComparison.Ordinal) &&
        new[] { alt.Target, alt.Evidence, cross.Target, cross.Evidence }.All(id =>
            !html.Contains(id.ToString("N"), StringComparison.Ordinal) &&
            !exported.Contains(id.ToString("N"), StringComparison.Ordinal)),
        "Validated HTML and JSON do not expose ambiguous candidates or outside-scope evidence.");
}
finally { folder.Delete(recursive: true); }
Console.WriteLine($"Typed dependency relationship report: {checks} checks passed.");
