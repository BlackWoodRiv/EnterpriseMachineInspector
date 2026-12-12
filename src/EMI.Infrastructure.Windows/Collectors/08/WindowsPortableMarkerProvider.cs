using EMI.Abstractions;
using EMI.Domain;
using EMI.Infrastructure.Windows.Security;

namespace EMI.Infrastructure.Windows.Collectors;

public enum PortableMarkerReadStatus { Present, Missing, AccessDenied, Unsupported, NotCollected }

/// <summary>Probes only explicitly named direct executable markers, using attributes-only handles.</summary>
public static class WindowsPortableMarkerProvider
{
    public const int MaximumMarkers = 16;

    public static OperationRequest CreateRequest(Guid scope, string root, string file)
    {
        if (scope == Guid.Empty || !WindowsFileScope.IsSafeComponent(file) ||
            !file.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
            !WindowsFileScope.TryNormalizeRoot(root, out var normalized) || normalized.Length <= 3 ||
            !WindowsFileScope.TryCreateResourceId(normalized, file, out var path))
            throw new ArgumentException("Expected one exact local .exe marker under an explicitly selected folder.");
        return new(new(scope, "08", ScopedOperation.FileMetadata, path), new(OperationBudgetUnit.Items, 1));
    }

    public static PortableMarkerReadStatus Read(Guid scope, string root, string file,
        IScopedOperationAuthorizer authorizer, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var request = CreateRequest(scope, root, file);
        if (authorizer.TryCharge(request).Decision != OperationConsentResult.Approved)
            return PortableMarkerReadStatus.NotCollected;
        if (!OperatingSystem.IsWindows()) return PortableMarkerReadStatus.Unsupported;
        token.ThrowIfCancellationRequested();

        var path = request.Scope.ResourceId;
        // The root is fixed and local. Refuse paths inside Windows regardless of the executable name.
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows, Environment.SpecialFolderOption.DoNotVerify);
        if (windows.Length <= 3 || path.StartsWith(windows.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase))
            return PortableMarkerReadStatus.NotCollected;
        try
        {
            using var directory = WindowsDirectoryBoundary.OpenApprovedRoot(path[..path.LastIndexOf('\\')]);
            token.ThrowIfCancellationRequested();
            using var marker = directory.OpenAttributesOnlyFile(file, reportMissing: true);
            token.ThrowIfCancellationRequested();
            return PortableMarkerReadStatus.Present;
        }
        catch (FileNotFoundException) { return PortableMarkerReadStatus.Missing; }
        catch (UnauthorizedAccessException) { return PortableMarkerReadStatus.AccessDenied; }
        catch (IOException) { return PortableMarkerReadStatus.NotCollected; }
    }
}
