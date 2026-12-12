using System.Runtime.InteropServices;
using EMI.Abstractions;
using EMI.Domain;
using EMI.Infrastructure.Windows.Security;
using Microsoft.Win32.SafeHandles;

namespace EMI.Infrastructure.Windows.Collectors;

public enum DatabaseFileMetadataStatus { Observed, Missing, AccessDenied, Unsupported, NotCollected }

public static partial class WindowsDatabaseFileMetadataProvider
{
    public const int MaximumFiles = 16;
    public const long MaximumReportedBytes = 1L << 50;

    public readonly record struct Sample(DatabaseFileMetadataStatus Status, long? Bytes = null);

    public static OperationRequest CreateRequest(Guid scope, string root, string file)
    {
        if (scope == Guid.Empty || !WindowsFileScope.IsSafeComponent(file) ||
            !WindowsFileScope.TryNormalizeRoot(root, out var normalized) || normalized.Length <= 3 ||
            !WindowsFileScope.TryCreateResourceId(normalized, file, out var path) ||
            Path.GetExtension(file).ToLowerInvariant() is not (".mdf" or ".ndf" or ".ldf" or ".db" or ".sqlite" or ".sqlite3"))
            throw new ArgumentException("Expected one exact supported database filename under a local folder.");
        return new(new(scope, "14", ScopedOperation.FileMetadata, path), new(OperationBudgetUnit.Items, 1));
    }

    public static Sample Read(Guid scope, string root, string file,
        IScopedOperationAuthorizer authorizer, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var request = CreateRequest(scope, root, file);
        if (authorizer.TryCharge(request).Decision != OperationConsentResult.Approved)
            return new(DatabaseFileMetadataStatus.NotCollected);
        if (!OperatingSystem.IsWindows()) return new(DatabaseFileMetadataStatus.Unsupported);
        token.ThrowIfCancellationRequested();
        string path = request.Scope.ResourceId;
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows, Environment.SpecialFolderOption.DoNotVerify);
        if (windows.Length <= 3 || path.StartsWith(windows.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase))
            return new(DatabaseFileMetadataStatus.NotCollected);

        try
        {
            using var directory = WindowsDirectoryBoundary.OpenApprovedRoot(path[..path.LastIndexOf('\\')]);
            token.ThrowIfCancellationRequested();
            using var handle = directory.OpenAttributesOnlyFile(file, reportMissing: true);
            token.ThrowIfCancellationRequested();
            bool sized = GetSize(handle, out long bytes) != 0 && bytes is >= 0 and <= MaximumReportedBytes;
            token.ThrowIfCancellationRequested();
            // The marker is observed even if optional size metadata is not available or out of scope.
            return new(DatabaseFileMetadataStatus.Observed, sized ? bytes : null);
        }
        catch (FileNotFoundException) { return new(DatabaseFileMetadataStatus.Missing); }
        catch (UnauthorizedAccessException) { return new(DatabaseFileMetadataStatus.AccessDenied); }
        catch (IOException) { return new(DatabaseFileMetadataStatus.NotCollected); }
    }

    [LibraryImport("kernel32.dll", EntryPoint = "GetFileSizeEx", SetLastError = true)]
    private static partial int GetSize(SafeFileHandle file, out long bytes);
}
