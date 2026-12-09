using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Reporting;

if (args is not ["--normalize-mounted-volume", "0", "1", "3"])
{
    Console.Error.WriteLine("Expected a complete normalized directory-only fixed-volume observation.");
    return 2;
}

Guid scope = Guid.NewGuid(), snapshot = Guid.NewGuid(), volume = Guid.NewGuid(), mount = Guid.NewGuid();
var at = DateTimeOffset.UtcNow;
const SuppliedStorageCoverage full = SuppliedStorageCoverage.Complete;
var evidence = ApprovedVolumeMountReport.Project(scope, snapshot, at, [volume],
    [new(scope, snapshot, volume, SuppliedMountSource.DriveLetters, at, full),
     new(scope, snapshot, volume, SuppliedMountSource.DirectoryMounts, at, full)],
    [new(scope, snapshot, volume, SuppliedMountSource.DirectoryMounts, mount)],
    [new(scope, snapshot, volume, at, full, SuppliedMountedVolumeKind.Fixed)]);
if (evidence.Status != RunStatus.Success || !evidence.Observations.Any(item =>
    item.Field == "mountPattern" && item.Value is "DirectoryMountOnly"))
    throw new InvalidOperationException("Supplied fixed-volume evidence did not establish a directory-only mount.");

var directory = Directory.CreateTempSubdirectory("emi-approved-mounted-volume-report-");
try
{
    var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", at, at, evidence.Status,
        [new(Guid.NewGuid(), new("04", "Storage"), at, at, 0, evidence)]);
    ReportWriter.Write(report, directory);
    var bundle = ReportValidator.LoadSnapshot(directory);
    if (bundle is not { Validation.Valid: true, Classification: DataClassification.Restricted, Report: not null })
        throw new InvalidOperationException("The normalized fixture bundle did not validate.");
    foreach (string artifact in new[] {"summary.json", "index.html"})
    {
        string contents = File.ReadAllText(Path.Combine(directory.FullName, artifact));
        if (!contents.Contains("DirectoryMountOnly", StringComparison.Ordinal) ||
            new[] {scope, snapshot, volume, mount}.Any(value => contents.Contains(value.ToString("D"), StringComparison.OrdinalIgnoreCase)))
            throw new InvalidOperationException("The fixture output did not preserve the approved evidence boundary.");
    }
}
finally { directory.Delete(recursive: true); }

Console.WriteLine("EMI_NORMALIZED_STORAGE_MOUNT_REPORT_PASSED");
return 0;
