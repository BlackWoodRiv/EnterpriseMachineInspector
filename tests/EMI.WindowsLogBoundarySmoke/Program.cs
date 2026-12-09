using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using EMI.Application.Analysis;

if (!OperatingSystem.IsWindows() ||
    !string.Equals(Environment.GetEnvironmentVariable("GITHUB_ACTIONS"), "true", StringComparison.Ordinal) ||
    !string.Equals(Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT"), "github-hosted", StringComparison.Ordinal))
    throw new InvalidOperationException("Run the native log fixture only on disposable hosted Windows.");

VerifyTemporaryBoundaries();
Console.WriteLine("Disposable Windows log fixture: locked, denied, unsupported and coverage gap verified.");

[SupportedOSPlatform("windows")]
static void VerifyTemporaryBoundaries()
{
    var root = Directory.CreateTempSubdirectory("emi-native-log-fixture-");
    try
    {
        string locked = Path.Combine(root.FullName, "locked.fixture");
        string denied = Path.Combine(root.FullName, "denied.fixture");
        string readable = Path.Combine(root.FullName, "empty.fixture");
        foreach (var path in new[] { locked, denied, readable })
        {
            using var empty = File.Open(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        }

        using (var held = File.Open(locked, FileMode.Open, FileAccess.Read, FileShare.None))
            Expect(new(ObserveOpenOnly(locked)), LogReadOutcome.Locked);

        var deniedFile = new FileInfo(denied);
        var original = deniedFile.GetAccessControl(AccessControlSections.Access);
        string originalDacl = original.GetSecurityDescriptorSddlForm(AccessControlSections.Access);
        var modified = deniedFile.GetAccessControl(AccessControlSections.Access);
        using var identity = WindowsIdentity.GetCurrent();
        var user = identity.User ?? throw new InvalidOperationException("No Windows identity for disposable fixture.");
        var denial = new FileSystemAccessRule(user, FileSystemRights.ReadData, AccessControlType.Deny);
        modified.AddAccessRule(denial);
        deniedFile.SetAccessControl(modified);
        try
        {
            Expect(new(ObserveOpenOnly(denied)), LogReadOutcome.AccessDenied);
        }
        finally
        {
            // The persisted deny ACE can be canonicalized by NTFS. Reapply the original
            // access section explicitly instead of assuming the added rule can be matched.
            var restoration = new FileSecurity();
            restoration.SetSecurityDescriptorSddlForm(originalDacl, AccessControlSections.Access);
            deniedFile.SetAccessControl(restoration);
        }

        if (ObserveOpenOnly(denied) != LogAccessAttempt.Readable)
            throw new InvalidOperationException("The restored disposable fixture was not readable.");
        if (deniedFile.GetAccessControl(AccessControlSections.Access)
                .GetSecurityDescriptorSddlForm(AccessControlSections.Access) != originalDacl)
            throw new InvalidOperationException("The restored disposable fixture did not match its original access descriptor.");
        var safeAccess = ObserveOpenOnly(readable);
        if (safeAccess != LogAccessAttempt.Readable)
            throw new InvalidOperationException("The empty local fixture must be readable.");
        // The format and completeness signals are supplied synthetic classifications. No
        // format guessing, byte reads, or live log-source processing occurs.
        Expect(new(safeAccess, LogFormatEvidence.Unsupported), LogReadOutcome.UnsupportedFormat);
        Expect(new(safeAccess, LogFormatEvidence.Supported, LogWindowEvidence.Partial, 0), LogReadOutcome.RetentionOrCoverageGap);
        foreach (var path in new[] { locked, denied, readable })
            if (new FileInfo(path).Length != 0)
                throw new InvalidOperationException("The fixture payload was modified.");
    }
    finally
    {
        root.Delete(recursive: true);
    }
}

static LogAccessAttempt ObserveOpenOnly(string file)
{
    try
    {
        using var read = File.Open(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        return LogAccessAttempt.Readable;
    }
    catch (UnauthorizedAccessException)
    {
        return LogAccessAttempt.AccessDenied;
    }
    catch (IOException error) when (unchecked((uint)error.HResult) is 0x80070020u or 0x80070021u)
    {
        // Win32 ERROR_SHARING_VIOLATION or ERROR_LOCK_VIOLATION.
        return LogAccessAttempt.Locked;
    }
}

static void Expect(LogReadEvidence evidence, LogReadOutcome expected)
{
    if (ApplicationLogAccessCoverage.Classify(evidence) != expected)
        throw new InvalidOperationException($"Unexpected disposable fixture outcome: expected {expected}.");
}
