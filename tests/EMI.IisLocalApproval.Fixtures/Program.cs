using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Reporting;

if (args is not ["--normalize-local", "1", "1", "1", "1"])
{
    Console.Error.WriteLine("Expected positive normalized role, declaration, native default and effective setting checks.");
    return 2;
}

Guid scope = Guid.NewGuid(), snapshot = Guid.NewGuid(), server = Guid.NewGuid();
var at = DateTimeOffset.UtcNow;
var evidence = ApprovedIisConfigurationReport.Project(scope, snapshot, server, at,
    new(scope, snapshot, server, at, IisInstallationEvidence.Installed),
    new(scope, snapshot, server, at, IisConfigurationSource.Local),
    new(scope, snapshot, server, at, new(IisConfigurationRead.Readable, IisConfigurationSource.Local)));
if (evidence.Status != RunStatus.Success ||
    !evidence.Observations.Any(item => item.Field == "configurationEvidenceOutcome" && item.Value is "EffectiveLocal"))
    throw new InvalidOperationException("Supplied local effective-read evidence did not correlate.");

var directory = Directory.CreateTempSubdirectory("emi-local-iis-report-");
try
{
    var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", at, at, evidence.Status,
        [new(Guid.NewGuid(), new("11", "IIS"), at, at, 0, evidence)]);
    ReportWriter.Write(report, directory);
    var bundle = ReportValidator.LoadSnapshot(directory);
    if (bundle is not { Validation.Valid: true, Classification: DataClassification.Restricted, Report: not null })
        throw new InvalidOperationException("The normalized fixture bundle did not validate.");
    foreach (string artifact in new[] {"summary.json", "index.html"})
    {
        string contents = File.ReadAllText(Path.Combine(directory.FullName, artifact));
        if (!contents.Contains("EffectiveLocal", StringComparison.Ordinal) ||
            new[] {scope, snapshot, server}.Any(value => contents.Contains(value.ToString("D"), StringComparison.OrdinalIgnoreCase)))
            throw new InvalidOperationException("The fixture bundle did not preserve scope-safe evidence.");
    }
}
finally { directory.Delete(recursive: true); }

Console.WriteLine("EMI_NORMALIZED_IIS_LOCAL_REPORT_PASSED");
return 0;
