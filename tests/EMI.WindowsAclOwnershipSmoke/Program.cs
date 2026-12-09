using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using EMI.Application.Analysis;

VerifyNormalizedBoundary();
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
        bool originalGroupPresent = original.GetGroup(typeof(SecurityIdentifier)) is SecurityIdentifier;
        var scope = Guid.NewGuid();
        var attributes = file.GetAccessControl(ownership);
        // Keep only presence; no SID or directory name is copied into report or test output.
        var observed = ScopedOwnershipEvidence.Assess(scope, new(scope, OwnershipCoverage.Observed,
            attributes.GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier,
            attributes.GetGroup(typeof(SecurityIdentifier)) is SecurityIdentifier));
        var after = file.GetAccessControl(integrity).GetSecurityDescriptorSddlForm(integrity);
        if (observed is not { Coverage: OwnershipCoverage.Observed, OwnerPresent: true } ||
            observed.GroupPresent != originalGroupPresent || after != before || file.Length != 0)
            throw new InvalidOperationException("The selected owner/group metadata or ACL integrity check failed.");
    }
    finally
    {
        root.Delete(recursive: true);
    }
}
