using EMI.Abstractions;
using EMI.Domain;
using EMI.Infrastructure.Windows.Security;

namespace EMI.Infrastructure.Windows.Collectors;

public enum IisMetadataFolderRole { ApplicationRoot, SeparatelyApprovedNeighbor }
public readonly record struct IisMetadataFolder(string Path, IisMetadataFolderRole Role);
public sealed record IisMetadataSummary(int ConfigurationMarkers, int OtherJson, int Text, int LogIndicators,
    int BackupIndicators, int DeploymentIndicators, int ReparseEntriesSkipped, bool Limited);

/// <summary>Reads immediate, metadata-only entries through an approved, no-reparse Windows directory handle.</summary>
public static class WindowsIisFolderMetadataReader
{
    public const int MaximumFolders = 8;
    public const int MaximumEntries = 128;

    public static bool TryNormalize(string path, out string root)
    {
        root = string.Empty;
        if (path.Length is < 4 or > 512 || path[2] != '\\' || path.Contains('/') || path.Contains('%') ||
            !WindowsFileScope.TryNormalizeRoot(path, out var candidate) || candidate.Length <= 3)
            return false;
        root = candidate;
        return true;
    }

    public static OperationRequest Request(Guid operation, IisMetadataFolder folder)
    {
        if (operation == Guid.Empty || !Enum.IsDefined(folder.Role) || !TryNormalize(folder.Path, out string root))
            throw new ArgumentException("Expected an exact local directory, role, and operation identity.");
        return new(new(operation, "11", ScopedOperation.FileMetadata, root + "|iis-folder=" + folder.Role),
            new(OperationBudgetUnit.Items, MaximumEntries));
    }

    public static (string Coverage, IisMetadataSummary? Summary) Read(IScopedOperationAuthorizer authorizer,
        Guid operation, IisMetadataFolder folder, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(authorizer);
        token.ThrowIfCancellationRequested();
        var request = Request(operation, folder);
        if (authorizer.TryCharge(request).Decision != OperationConsentResult.Approved)
            return ("NotAuthorized", null);
        token.ThrowIfCancellationRequested();
        _ = TryNormalize(folder.Path, out var root);
        try
        {
            using var boundary = WindowsDirectoryBoundary.OpenApprovedRoot(root);
            return ("Observed", Summarize(boundary.ReadEntries(MaximumEntries, token), token));
        }
        catch (UnauthorizedAccessException) { return ("AccessDenied", null); }
        catch (NotSupportedException) { return ("Unsupported", null); }
        catch (IOException) { return ("UnavailableOrUnsafePath", null); }
    }

    public static IisMetadataSummary Summarize(WindowsDirectoryListing listing, CancellationToken token = default)
    {
        int markers = 0, json = 0, text = 0, log = 0, backup = 0, deployment = 0, reparse = 0;
        var entries = listing.Entries.Take(MaximumEntries + 1).ToArray();
        foreach (var entry in entries.Take(MaximumEntries))
        {
            token.ThrowIfCancellationRequested();
            if ((entry.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                reparse++;
                continue;
            }
            if (!WindowsFileScope.IsSafeComponent(entry.Name))
                continue;
            string name = entry.Name.ToLowerInvariant();
            if ((entry.Attributes & FileAttributes.Directory) != 0)
            {
                if (name is "backup" or "backups") backup++;
                if (name is "log" or "logs") log++;
                if (name is "bin" or "publish" or "wwwroot") deployment++;
                continue;
            }

            var extension = Path.GetExtension(name);
            if (name is "web.config" or "appsettings.json" ||
                (extension == ".json" && name.StartsWith("appsettings.", StringComparison.Ordinal)))
                markers++;
            else if (extension == ".json") json++;
            if (extension == ".txt") text++;
            if (extension == ".log") log++;
            if (extension is ".bak" or ".backup") backup++;
            if (extension is ".dll" or ".exe" || name.EndsWith(".deps.json", StringComparison.Ordinal)) deployment++;
        }
        return new(markers, json, text, log, backup, deployment, reparse,
            listing.EntryLimitReached || entries.Length >= MaximumEntries);
    }
}
