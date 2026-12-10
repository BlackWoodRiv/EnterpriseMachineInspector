using EMI.Abstractions;
using EMI.Domain;
using EMI.Infrastructure.Windows.Security;

namespace EMI.Infrastructure.Windows.Collectors;

public enum IisMetadataFolderRole { ApplicationRoot, SeparatelyApprovedNeighbor, SeparatelyApprovedPeerParent }
public enum IisEntryPurpose { Configuration, Data, DiagnosticLog, Backup, Archive, Deployment, Source, StaticAsset, Test, Document, Unknown }
public readonly record struct IisMetadataFolder(string Path, IisMetadataFolderRole Role);
public readonly record struct IisEntryPurposeCount(IisEntryPurpose Purpose, int Files, int Folders);
public sealed record IisMetadataSummary(int ConfigurationMarkers, int OtherJson, int Text, int LogIndicators,
    int BackupIndicators, int DeploymentIndicators, int ReparseEntriesSkipped, bool Limited)
{
    public IReadOnlyList<IisEntryPurposeCount> PurposeCounts { get; init; } = [];
}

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

    public static bool IsDirectParent(string parent, string child)
    {
        if (!TryNormalize(parent, out var approved) || !TryNormalize(child, out var application))
            return false;
        int separator = application.LastIndexOf('\\');
        return separator > 2 && application.AsSpan(0, separator).SequenceEqual(approved);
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
            return ("Observed", Summarize(boundary.ReadEntries(MaximumEntries, token), token,
                directoriesOnly: folder.Role == IisMetadataFolderRole.SeparatelyApprovedPeerParent));
        }
        catch (UnauthorizedAccessException) { return ("AccessDenied", null); }
        catch (NotSupportedException) { return ("Unsupported", null); }
        catch (IOException) { return ("UnavailableOrUnsafePath", null); }
    }

    public static IisMetadataSummary Summarize(WindowsDirectoryListing listing, CancellationToken token = default,
        bool directoriesOnly = false)
    {
        int markers = 0, json = 0, text = 0, log = 0, backup = 0, deployment = 0, reparse = 0;
        var entries = listing.Entries.Take(MaximumEntries + 1).ToArray();
        var counters = new Dictionary<IisEntryPurpose, (int Files, int Folders)>();
        foreach (var entry in entries.Take(MaximumEntries))
        {
            token.ThrowIfCancellationRequested();
            bool isDirectory = (entry.Attributes & FileAttributes.Directory) != 0;
            if (directoriesOnly && !isDirectory) continue;
            if ((entry.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                reparse++;
                continue;
            }
            if (!WindowsFileScope.IsSafeComponent(entry.Name))
                continue;
            string name = entry.Name.ToLowerInvariant();
            var purpose = GuessPurpose(name, isDirectory);
            var (files, folders) = counters.GetValueOrDefault(purpose);
            counters[purpose] = isDirectory ? (files, folders + 1) : (files + 1, folders);
            if (isDirectory)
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
            listing.EntryLimitReached || entries.Length >= MaximumEntries)
        {
            PurposeCounts = Array.AsReadOnly(counters.OrderBy(pair => pair.Key)
                .Select(pair => new IisEntryPurposeCount(pair.Key, pair.Value.Files, pair.Value.Folders)).ToArray())
        };
    }
    internal static IisEntryPurpose GuessPurpose(string name, bool directory)
    {
        if (directory)
        {
            string tag = name.Split(['-', '_', '.', ' '], 2)[0];
            return tag switch
            {
                "configuration" or "config" or "settings" => IisEntryPurpose.Configuration,
                "data" or "database" => IisEntryPurpose.Data,
                "log" or "logs" or "diagnostics" => IisEntryPurpose.DiagnosticLog,
                "backup" or "backups" => IisEntryPurpose.Backup,
                "archive" or "archives" => IisEntryPurpose.Archive,
                "bin" or "publish" or "deploy" or "releases" => IisEntryPurpose.Deployment,
                "src" or "source" => IisEntryPurpose.Source,
                "assets" or "static" or "wwwroot" or "images" => IisEntryPurpose.StaticAsset,
                "test" or "tests" or "spec" or "specs" => IisEntryPurpose.Test,
                "docs" or "documentation" => IisEntryPurpose.Document,
                _ => IisEntryPurpose.Unknown
            };
        }
        if (name.EndsWith(".deps.json", StringComparison.Ordinal)) return IisEntryPurpose.Deployment;
        if (name == "appsettings.json" || name.StartsWith("appsettings.", StringComparison.Ordinal) &&
            name.EndsWith(".json", StringComparison.Ordinal)) return IisEntryPurpose.Configuration;
        return Path.GetExtension(name) switch
        {
            ".config" or ".ini" or ".yaml" or ".yml" or ".toml" => IisEntryPurpose.Configuration,
            ".json" or ".xml" or ".csv" or ".db" or ".sqlite" or ".parquet" => IisEntryPurpose.Data,
            ".log" or ".etl" => IisEntryPurpose.DiagnosticLog,
            ".bak" or ".backup" or ".bkp" => IisEntryPurpose.Backup,
            ".zip" or ".7z" or ".tar" or ".gz" => IisEntryPurpose.Archive,
            ".dll" or ".exe" or ".msi" => IisEntryPurpose.Deployment,
            ".cs" or ".csproj" or ".vb" or ".fs" or ".ts" or ".razor" => IisEntryPurpose.Source,
            ".css" or ".js" or ".svg" or ".png" or ".jpg" or ".webp" or ".woff2" => IisEntryPurpose.StaticAsset,
            ".txt" or ".md" or ".pdf" => IisEntryPurpose.Document,
            _ => IisEntryPurpose.Unknown
        };
    }

}
