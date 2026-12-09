using EMI.Application;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Infrastructure.Windows.Collectors;

if (!OperatingSystem.IsWindows() ||
    !string.Equals(Environment.GetEnvironmentVariable("GITHUB_ACTIONS"), "true", StringComparison.Ordinal) ||
    !string.Equals(Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT"), "github-hosted", StringComparison.Ordinal) ||
    !string.Equals(Environment.GetEnvironmentVariable("GITHUB_REF"), "refs/heads/main", StringComparison.Ordinal))
    throw new InvalidOperationException("Run the metadata fixture only on disposable hosted Windows for main.");

var root = Directory.CreateTempSubdirectory("emi-approved-backup-metadata-");
const string zeroName = "zero.fixture.bak", smallName = "small.fixture.bak";
string zeroPath = Path.Combine(root.FullName, zeroName), smallPath = Path.Combine(root.FullName, smallName);
bool createdZero = false, createdSmall = false;
try
{
    // Owner-approved scope: exactly two synthetic files. Never read or hash their contents.
    using (var zero = File.Open(zeroPath, FileMode.CreateNew, FileAccess.Write, FileShare.None)) { createdZero = true; }
    using (var small = File.Open(smallPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
    {
        createdSmall = true;
        small.SetLength(4);
    }
    var now = DateTimeOffset.UtcNow;
    var zeroTime = new DateTimeOffset(2025, 1, 2, 3, 4, 5, TimeSpan.Zero);
    var smallTime = zeroTime.AddDays(1);
    File.SetLastWriteTimeUtc(zeroPath, zeroTime.UtcDateTime);
    File.SetLastWriteTimeUtc(smallPath, smallTime.UtcDateTime);
    var scan = Guid.NewGuid();
    var zeroRequest = WindowsBackupFileMetadataReader.CreateRequest(scan, root.FullName, zeroName);
    var smallRequest = WindowsBackupFileMetadataReader.CreateRequest(scan, root.FullName, smallName);
    var authorizer = new ScanOperationConsent(scan, [
        new(Guid.NewGuid(), zeroRequest.Scope, zeroRequest.Budget, now.AddMinutes(-1), now.AddMinutes(2)),
        new(Guid.NewGuid(), smallRequest.Scope, smallRequest.Budget, now.AddMinutes(-1), now.AddMinutes(2))
    ], new FixtureClock(now));

    var denied = WindowsBackupFileMetadataReader.Read(authorizer, scan, root.FullName, "not-approved.bak", default);
    if (denied is not { Audit.Decision: OperationConsentResult.RequiresConsent, Status: BackupFileMetadataReadStatus.NotApproved,
        LengthBytes: null, LastWriteUtc: null })
        throw new InvalidOperationException("An unapproved name was not refused before metadata access.");

    var first = WindowsBackupFileMetadataReader.Read(authorizer, scan, root.FullName, zeroName, default);
    var second = WindowsBackupFileMetadataReader.Read(authorizer, scan, root.FullName, smallName, default);
    if (first is not { Audit.Decision: OperationConsentResult.Approved, Status: BackupFileMetadataReadStatus.Observed, LengthBytes: 0 } ||
        second is not { Audit.Decision: OperationConsentResult.Approved, Status: BackupFileMetadataReadStatus.Observed, LengthBytes: 4 } ||
        first.LastWriteUtc != zeroTime || second.LastWriteUtc != smallTime ||
        first.LastWriteUtc?.Offset != TimeSpan.Zero || second.LastWriteUtc?.Offset != TimeSpan.Zero)
        throw new InvalidOperationException("The attributes-only evidence did not match the two owned fixture sizes and UTC timestamps.");

    var exhausted = WindowsBackupFileMetadataReader.Read(authorizer, scan, root.FullName, zeroName, default);
    if (exhausted is not { Audit.Decision: OperationConsentResult.BudgetExceeded, Status: BackupFileMetadataReadStatus.NotApproved,
        LengthBytes: null, LastWriteUtc: null })
        throw new InvalidOperationException("The already used per-file consent budget was not enforced.");

    Guid a = Guid.NewGuid(), b = Guid.NewGuid();
    var report = BackupFileMetadataReportEvidence.Project([a, b],
        [new(a, BackupFileMetadataState.Observed, first.CapturedAtUtc, first.LengthBytes, first.LastWriteUtc),
         new(b, BackupFileMetadataState.Observed, second.CapturedAtUtc, second.LengthBytes, second.LastWriteUtc)], DateTimeOffset.UtcNow);
    if (report.Status != RunStatus.Success ||
        report.Observations.Single(row => row.Field == "observedByteSubtotal").Value is not 4UL ||
        report.Observations.Single(row => row.Field == "newestObservedLastWriteUtc").Value is not DateTimeOffset newest ||
        newest != smallTime)
        throw new InvalidOperationException("The standard report evidence did not preserve the accepted metadata.");

    if (new FileInfo(zeroPath).Length != 0 || new FileInfo(smallPath).Length != 4 ||
        File.GetLastWriteTimeUtc(zeroPath) != zeroTime.UtcDateTime || File.GetLastWriteTimeUtc(smallPath) != smallTime.UtcDateTime)
        throw new InvalidOperationException("The selected metadata changed during inspection.");
}
finally
{
    if (createdSmall) File.Delete(smallPath);
    if (createdZero) File.Delete(zeroPath);
    root.Delete(recursive: false);
}
if (Directory.Exists(root.FullName))
    throw new InvalidOperationException("The owned fixture directory was not removed.");
Console.WriteLine("EMI_BACKUP_METADATA_ONLY_PASSED: two owned sizes, UTC times, consent, no-content inspection and cleanup.");

sealed class FixtureClock(DateTimeOffset now) : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => now;
}
