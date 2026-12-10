using EMI.Abstractions;
using EMI.Domain;
using EMI.Infrastructure.Windows.Security;

namespace EMI.Infrastructure.Windows.Collectors;

public readonly record struct DataMetadataProgress(int Examined, int Files, int Folders);

public sealed record DataMetadataSummary(int Examined, int Files, int Folders, int UnreadableDirectories,
    int RejectedNames, int SkippedReparsePoints, int ProtectedEntries, int DepthLimitedDirectories,
    bool EntryLimitReached, IReadOnlyList<IisEntryPurposeCount> PurposeCounts)
{
    public bool CoverageLimited => EntryLimitReached || UnreadableDirectories != 0 || RejectedNames != 0 ||
        SkippedReparsePoints != 0 || ProtectedEntries != 0 || DepthLimitedDirectories != 0;
}

/// <summary>Read-only, aggregate, explicitly scoped inventory of a fixed non-Windows volume.</summary>
public static class WindowsDataMetadataInventory
{
    public const int MaximumRoots = 4;
    public const int MaximumEntries = 20_000;
    public const int MaximumDepth = 12;

    public static bool TryNormalizeRoot(string value, out string root)
    {
        root = string.Empty;
        if (value.Length is < 3 or > 512 || value.Contains('/') || value.Contains('%') ||
            !WindowsFileScope.TryNormalizeRoot(value, out var normalized) ||
            normalized[3..].Split('\\').Any(IsProtected))
            return false;
        root = normalized;
        return true;
    }

    public static OperationRequest Request(Guid operation, string root)
    {
        if (operation == Guid.Empty || !TryNormalizeRoot(root, out var canonical))
            throw new ArgumentException("Expected a bounded explicit local data root.");
        return new(new(operation, "19", ScopedOperation.FileMetadata, canonical + "|data-volume-inventory"),
            new(OperationBudgetUnit.Items, MaximumEntries));
    }

    public static (string Coverage, DataMetadataSummary? Summary) Read(IScopedOperationAuthorizer authorizer,
        Guid operation, string root, CancellationToken token, Action<DataMetadataProgress>? progress = null)
    {
        ArgumentNullException.ThrowIfNull(authorizer);
        token.ThrowIfCancellationRequested();
        var request = Request(operation, root);
        if (authorizer.TryCharge(request).Decision != OperationConsentResult.Approved)
            return ("NotAuthorized", null);
        token.ThrowIfCancellationRequested();
        _ = TryNormalizeRoot(root, out string canonical);
        try
        {
            using var boundary = WindowsDirectoryBoundary.OpenApprovedDataRoot(canonical);
            if (boundary is null) return ("WindowsVolumeExcluded", null);
            var result = Summarize((relative, limit, ct) => boundary.ReadEntriesBelow(relative, limit, ct).Entries,
                MaximumDepth, MaximumEntries, token, progress);
            return (result.CoverageLimited ? "PartialCoverage" : "CompletedWithinScope", result);
        }
        catch (UnauthorizedAccessException) { return ("AccessDenied", null); }
        catch (NotSupportedException) { return ("Unsupported", null); }
        catch (IOException) { return ("UnverifiedOrUnavailableVolume", null); }
    }

    /// <summary>Maps a bounded metadata provider to counts; no source names or paths can leave this method.</summary>
    public static DataMetadataSummary Summarize(
        Func<string, int, CancellationToken, IEnumerable<WindowsDirectoryEntry>> enumerate,
        int maximumDepth, int maximumEntries, CancellationToken token = default,
        Action<DataMetadataProgress>? progress = null)
    {
        ArgumentNullException.ThrowIfNull(enumerate);
        if (maximumDepth is < 1 or > MaximumDepth || maximumEntries is < 1 or > MaximumEntries)
            throw new ArgumentOutOfRangeException(nameof(maximumEntries), "Expected bounded traversal limits.");
        int protectedCount = 0;
        var sample = WindowsFileTraversal.Walk((path, limit, ct) => Guarded(path, limit, ct), maximumDepth, maximumEntries, token, progress);
        int files = 0, folders = 0;
        var counts = new Dictionary<IisEntryPurpose, (int Files, int Folders)>();
        foreach (var row in sample.Entries)
        {
            token.ThrowIfCancellationRequested();
            if (row.IsReparsePoint) continue;
            var name = row.RelativePath[(row.RelativePath.LastIndexOf('\\') + 1)..].ToLowerInvariant();
            var purpose = WindowsIisFolderMetadataReader.GuessPurpose(name, row.IsDirectory);
            var (fileCount, folderCount) = counts.GetValueOrDefault(purpose);
            if (row.IsDirectory) { folders++; counts[purpose] = (fileCount, folderCount + 1); }
            else { files++; counts[purpose] = (fileCount + 1, folderCount); }
        }

        return new(sample.ExaminedEntries, files, folders, sample.UnreadableDirectories,
            sample.RejectedNames - protectedCount, sample.ReparsePoints, protectedCount,
            sample.DepthLimitedDirectories, sample.EntryLimitReached, Array.AsReadOnly(counts.OrderBy(pair => pair.Key)
                .Select(pair => new IisEntryPurposeCount(pair.Key, pair.Value.Files, pair.Value.Folders)).ToArray()));

        IEnumerable<FileTraversalEntry> Guarded(string relative, int limit, CancellationToken ct)
        {
            foreach (var entry in enumerate(relative, limit, ct).Take(limit))
            {
                ct.ThrowIfCancellationRequested();
                bool directory = entry.Attributes.HasFlag(FileAttributes.Directory);
                if (directory && IsProtected(entry.Name))
                {
                    protectedCount++;
                    // Count in the examined-entry budget without adding a path or enqueueing the directory.
                    yield return new(string.Empty, true);
                }
                else
                    yield return new(entry.Name, directory, entry.Attributes.HasFlag(FileAttributes.ReparsePoint));
            }
        }
    }

    private static bool IsProtected(string value) =>
        value.Equals("System Volume Information", StringComparison.OrdinalIgnoreCase) ||
        value.Equals("$RECYCLE.BIN", StringComparison.OrdinalIgnoreCase) ||
        value.Equals("Recovery", StringComparison.OrdinalIgnoreCase) ||
        value.Equals("Windows", StringComparison.OrdinalIgnoreCase);
}
