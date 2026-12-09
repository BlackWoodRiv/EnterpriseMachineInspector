using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using EMI.Application;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Infrastructure.Windows.Collectors;

VerifyNormalizedBoundary();
VerifyConsentBoundary();
if (args is ["--portable"])
{
    Console.WriteLine("Portable ownership normalization and authorization verified.");
    return;
}
if (args.Length != 0)
    throw new ArgumentException("Expected no arguments or --portable.");
if (!OperatingSystem.IsWindows() ||
    !string.Equals(Environment.GetEnvironmentVariable("GITHUB_ACTIONS"), "true", StringComparison.Ordinal) ||
    !string.Equals(Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT"), "github-hosted", StringComparison.Ordinal))
    throw new InvalidOperationException("Run the native ownership fixture only on disposable hosted Windows.");

VerifyDisposableFile();
Console.WriteLine("Disposable Windows owner/group evidence verified without ACL changes.");

static void VerifyNormalizedBoundary()
{
    var scope = Guid.NewGuid();
    var foreign = ScopedOwnershipEvidence.Assess(scope, new(Guid.NewGuid(), OwnershipCoverage.Observed, true, true));
    var denied = ScopedOwnershipEvidence.Assess(scope, new(scope, OwnershipCoverage.AccessDenied));
    if (foreign is not { Coverage: OwnershipCoverage.NotApproved, OwnerPresent: null, GroupPresent: null } ||
        denied is not { Coverage: OwnershipCoverage.AccessDenied, OwnerPresent: null, GroupPresent: null })
        throw new InvalidOperationException("An unapproved or denied path cannot disclose ownership.");
}

static void VerifyConsentBoundary()
{
    const string root = @"C:\emi-ownership-fixture";
    var scan = Guid.NewGuid();
    var now = new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero);
    var request = WindowsFileOwnershipReader.CreateRequest(scan, root, "empty.fixture");
    var valid = new OperationApproval(Guid.NewGuid(), request.Scope, request.Budget, now, now.AddMinutes(1));
    var authorizer = new ScanOperationConsent(scan, [valid], new FixtureClock(now));
    var expired = new ScanOperationConsent(scan, [valid], new FixtureClock(valid.ExpiresAt.AddTicks(1)));
    if (WindowsFileOwnershipReader.Read(authorizer, scan, root, "sibling.fixture", default) is not
            { Audit.Decision: OperationConsentResult.RequiresConsent, Ownership: null } ||
        WindowsFileOwnershipReader.Read(expired, scan, root, "empty.fixture", default) is not
            { Audit.Decision: OperationConsentResult.OutsideApprovalWindow, Ownership: null })
        throw new InvalidOperationException("Sibling or expired approvals reached ownership file I/O.");

    try
    {
        WindowsFileOwnershipReader.CreateRequest(scan, root, @"..\sibling.fixture");
        throw new InvalidOperationException("The ownership path escaped its approved root.");
    }
    catch (ArgumentException) { }
}

[SupportedOSPlatform("windows")]
static void VerifyDisposableFile()
{
    var root = Directory.CreateTempSubdirectory("emi-owned-acl-boundary-");
    try
    {
        var path = Path.Combine(root.FullName, "empty.fixture");
        using (File.Open(path, FileMode.CreateNew, FileAccess.Write, FileShare.None)) { }
        var file = new FileInfo(path);
        const AccessControlSections ownership = AccessControlSections.Owner | AccessControlSections.Group;
        const AccessControlSections integrity = ownership | AccessControlSections.Access;
        var original = file.GetAccessControl(integrity);
        var before = original.GetSecurityDescriptorSddlForm(integrity);
        bool expectedOwner = original.GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier;
        bool expectedGroup = original.GetGroup(typeof(SecurityIdentifier)) is SecurityIdentifier;
        var scan = Guid.NewGuid();
        var now = DateTimeOffset.UtcNow;
        var request = WindowsFileOwnershipReader.CreateRequest(scan, root.FullName, file.Name);
        const string linkName = "reparse.fixture";
        File.CreateSymbolicLink(Path.Combine(root.FullName, linkName), path);
        var link = WindowsFileOwnershipReader.CreateRequest(scan, root.FullName, linkName);
        var authorizer = new ScanOperationConsent(scan, [
            new(Guid.NewGuid(), request.Scope, request.Budget, now, now.AddMinutes(1)),
            new(Guid.NewGuid(), link.Scope, link.Budget, now, now.AddMinutes(1))
        ], new FixtureClock(now));
        var observed = WindowsFileOwnershipReader.Read(authorizer, scan, root.FullName, file.Name, default);
        var reparse = WindowsFileOwnershipReader.Read(authorizer, scan, root.FullName, linkName, default);
        var exhausted = WindowsFileOwnershipReader.Read(authorizer, scan, root.FullName, file.Name, default);
        var after = file.GetAccessControl(integrity).GetSecurityDescriptorSddlForm(integrity);
        if (observed is not { Audit.Decision: OperationConsentResult.Approved, Ownership.Status: RunStatus.Success } ||
            observed.Ownership.Observations.Count != 2 ||
            observed.Ownership.Observations.Single(item => item.Field == "ownerPresent").Value is not bool actualOwner ||
            observed.Ownership.Observations.Single(item => item.Field == "groupPresent").Value is not bool actualGroup ||
            actualOwner != expectedOwner || actualGroup != expectedGroup || after != before || file.Length != 0)
            throw new InvalidOperationException("The selected owner/group metadata or ACL integrity check failed.");
        if (reparse is not { Audit.Decision: OperationConsentResult.Approved,
                Ownership: { Status: RunStatus.Failed, ErrorCode: "OwnershipPathUnavailable", Observations.Count: 0 } } ||
            exhausted is not { Audit.Decision: OperationConsentResult.BudgetExceeded, Ownership: null })
            throw new InvalidOperationException("A reparse point or exhausted approval returned ownership metadata.");
    }
    finally
    {
        root.Delete(recursive: true);
    }
}

sealed class FixtureClock(DateTimeOffset now) : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => now;
}
