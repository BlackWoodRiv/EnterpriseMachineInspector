using System.Runtime.InteropServices;
using EMI.Abstractions;
using EMI.Domain;
using EMI.Infrastructure.Windows.Security;
using Microsoft.Win32.SafeHandles;

namespace EMI.Infrastructure.Windows.Collectors;

public enum BackupFileMetadataReadStatus { NotApproved, NotSupported, AccessDenied, Unavailable, Observed }

public sealed record AuthorizedBackupFileMetadata(OperationConsentAudit Audit, BackupFileMetadataReadStatus Status,
    ulong? LengthBytes = null, DateTimeOffset? LastWriteUtc = null, DateTimeOffset? CapturedAtUtc = null);

/// <summary>Reads size and last-write metadata only after exact file-metadata consent. No content handle is opened.</summary>
public static partial class WindowsBackupFileMetadataReader
{
    private const int FileBasicInfoClass = 0;
    private const int AccessDenied = 5;

    public static OperationRequest CreateRequest(Guid scanId, string approvedRoot, string relativeFile)
    {
        if (scanId == Guid.Empty)
            throw new ArgumentException("A scan identifier is required.", nameof(scanId));
        if (!relativeFile.EndsWith(".bak", StringComparison.OrdinalIgnoreCase) ||
            !WindowsFileScope.TryCreateResourceId(approvedRoot, relativeFile, out var path))
            throw new ArgumentException("Expected a safe relative .bak file under a local Windows drive path.");
        return new(new(scanId, "30", ScopedOperation.FileMetadata, path), new(OperationBudgetUnit.Items, 1));
    }

    public static AuthorizedBackupFileMetadata Read(IScopedOperationAuthorizer authorizer, Guid scanId,
        string approvedRoot, string relativeFile, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(authorizer);
        token.ThrowIfCancellationRequested();
        var request = CreateRequest(scanId, approvedRoot, relativeFile);
        var decision = authorizer.TryCharge(request);
        if (decision.Decision != OperationConsentResult.Approved)
            return new(decision, BackupFileMetadataReadStatus.NotApproved);
        token.ThrowIfCancellationRequested();
        if (!OperatingSystem.IsWindows())
            return new(decision, BackupFileMetadataReadStatus.NotSupported);

        string path = request.Scope.ResourceId;
        int split = path.LastIndexOf('\\');
        try
        {
            using var parent = WindowsDirectoryBoundary.OpenApprovedRoot(path[..Math.Max(3, split)]);
            token.ThrowIfCancellationRequested();
            using var file = parent.OpenBackupAttributesFile(path[(split + 1)..]);
            token.ThrowIfCancellationRequested();

            // The documented Win32 queries work on the pinned attributes-only handle.
            // https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-getfilesizeex
            // https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-getfileinformationbyhandleex
            if (!GetFileSizeEx(file, out long length))
                return Error(decision);
            token.ThrowIfCancellationRequested();
            if (!ReadFileBasicInfo(file, FileBasicInfoClass, out var info, (uint)Marshal.SizeOf<FileBasicInfo>()))
                return Error(decision);
            token.ThrowIfCancellationRequested();
            if (length < 0 || info.LastWriteTime <= 0)
                return new(decision, BackupFileMetadataReadStatus.Unavailable);

            var lastWrite = new DateTimeOffset(DateTime.FromFileTimeUtc(info.LastWriteTime));
            var captured = DateTimeOffset.UtcNow;
            return new(decision, BackupFileMetadataReadStatus.Observed, (ulong)length, lastWrite, captured);
        }
        catch (UnauthorizedAccessException)
        {
            return new(decision, BackupFileMetadataReadStatus.AccessDenied);
        }
        catch (Exception ex) when (ex is IOException or ArgumentOutOfRangeException)
        {
            return new(decision, BackupFileMetadataReadStatus.Unavailable);
        }
    }

    private static AuthorizedBackupFileMetadata Error(OperationConsentAudit audit) =>
        new(audit, Marshal.GetLastPInvokeError() == AccessDenied
            ? BackupFileMetadataReadStatus.AccessDenied : BackupFileMetadataReadStatus.Unavailable);

    [StructLayout(LayoutKind.Sequential)]
    private struct FileBasicInfo
    {
        public long CreationTime;
        public long LastAccessTime;
        public long LastWriteTime;
        public long ChangeTime;
        public uint FileAttributes;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetFileSizeEx(SafeFileHandle file, out long size);

    [LibraryImport("kernel32.dll", EntryPoint = "GetFileInformationByHandleEx", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ReadFileBasicInfo(SafeFileHandle file, int informationClass, out FileBasicInfo data, uint length);
}
