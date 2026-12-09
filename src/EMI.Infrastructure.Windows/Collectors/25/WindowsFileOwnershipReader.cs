using System.Runtime.InteropServices;
using EMI.Abstractions;
using EMI.Domain;
using EMI.Infrastructure.Windows.Security;
using Microsoft.Win32.SafeHandles;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed record AuthorizedFileOwnership(OperationConsentAudit Audit, Collection? Ownership);

/// <summary>Reads owner and primary group presence for one explicitly approved local file.</summary>
public static partial class WindowsFileOwnershipReader
{
    private const uint FileObject = 1;
    private const uint OwnerAndGroupSecurityInformation = 3;
    private const uint ErrorAccessDenied = 5;

    public static OperationRequest CreateRequest(Guid scanId, string approvedRoot, string relativeFile)
    {
        if (scanId == Guid.Empty)
            throw new ArgumentException("A scan identifier is required.", nameof(scanId));
        if (!WindowsFileScope.TryCreateResourceId(approvedRoot, relativeFile, out var path))
            throw new ArgumentException("Expected a safe relative file under a local Windows drive path.");
        return new(new(scanId, "25", ScopedOperation.FileMetadata, path), new(OperationBudgetUnit.Items, 1));
    }

    public static AuthorizedFileOwnership Read(IScopedOperationAuthorizer authorizer, Guid scanId,
        string approvedRoot, string relativeFile, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(authorizer);
        token.ThrowIfCancellationRequested();
        var request = CreateRequest(scanId, approvedRoot, relativeFile);
        var audit = authorizer.TryCharge(request);
        if (audit.Decision != OperationConsentResult.Approved)
            return new(audit, null);
        token.ThrowIfCancellationRequested();
        if (!OperatingSystem.IsWindows())
            return new(audit, new(RunStatus.NotSupported, "Windows file ownership metadata is unavailable.", []));

        string path = request.Scope.ResourceId;
        int separator = path.LastIndexOf('\\');
        try
        {
            using var directory = WindowsDirectoryBoundary.OpenApprovedRoot(path[..Math.Max(3, separator)]);
            token.ThrowIfCancellationRequested();
            using var file = directory.OpenOwnershipFile(path[(separator + 1)..]);
            token.ThrowIfCancellationRequested();
            return new(audit, ReadOwnerAndGroup(file));
        }
        catch (UnauthorizedAccessException)
        {
            return new(audit, Denied());
        }
        catch (IOException)
        {
            return new(audit, new(RunStatus.Failed, "The approved file could not be opened safely.", [],
                ErrorCode: "OwnershipPathUnavailable"));
        }
    }

    private static Collection ReadOwnerAndGroup(SafeFileHandle file)
    {
        uint error = GetSecurityInfo(file, FileObject, OwnerAndGroupSecurityInformation,
            out nint owner, out nint group, 0, 0, out nint descriptor);
        try
        {
            if (error == ErrorAccessDenied)
                return Denied();
            if (error != 0 || descriptor == 0)
                return new(RunStatus.Failed, "The file owner and group could not be read.", [],
                    ErrorCode: "OwnershipReadFailed");

            var now = DateTimeOffset.UtcNow;
            return new(RunStatus.Success, "Owner and primary group presence for one approved file.", [
                Presence("ownerPresent", owner != 0), Presence("groupPresent", group != 0)
            ]);

            Observation Presence(string field, bool present) =>
                new("ntfs.ownership", field, present, "GetSecurityInfo", now,
                    Classification: DataClassification.Restricted);
        }
        finally
        {
            if (descriptor != 0)
                _ = LocalFree(descriptor);
        }
    }

    private static Collection Denied() =>
        new(RunStatus.AccessDenied, "Read access to file ownership metadata was denied.", []);

    [LibraryImport("advapi32.dll")]
    private static partial uint GetSecurityInfo(SafeFileHandle handle, uint objectType, uint securityInformation,
        out nint owner, out nint group, nint dacl, nint sacl, out nint descriptor);

    [LibraryImport("kernel32.dll")]
    private static partial nint LocalFree(nint allocation);
}
