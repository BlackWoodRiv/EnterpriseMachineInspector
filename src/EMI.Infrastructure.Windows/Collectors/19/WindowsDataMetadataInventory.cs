using EMI.Abstractions;
using EMI.Domain;
using EMI.Infrastructure.Windows.Security;

namespace EMI.Infrastructure.Windows.Collectors;

public readonly record struct DataMetadataProgress(int Examined, int Files, int Folders);

public sealed record DataMetadataSummary(int Examined, int Files, int Folders, int UnreadableDirectories,
    int RejectedNames, int SkippedReparsePoints, int ProtectedEntries, int DepthLimitedDirectories,
    bool EntryLimitReached, IReadOnlyList<IisEntryPurposeCount> PurposeCounts)
{
    public int CandidateEntriesExamined { get; init; }
    public int KnownOmittedFileEntries { get; init; }
    public int SaturatedDirectoryCandidateWindows { get; init; }
    public int DeniedDirectories { get; init; }
    public int MissingDirectories { get; init; }
    public int IoFailureDirectories { get; init; }
    public bool TimeLimitReached { get; init; }

    public bool CoverageLimited => TimeLimitReached || KnownOmittedFileEntries != 0 || SaturatedDirectoryCandidateWindows != 0 || EntryLimitReached || UnreadableDirectories != 0 || RejectedNames != 0 ||
        SkippedReparsePoints != 0 || ProtectedEntries != 0 || DepthLimitedDirectories != 0;
}

/// <summary>Operator-selected reductions to the existing per-root limits. A default value is invalid.</summary>
public readonly record struct DataMetadataBudget(int Entries, int Depth, int Seconds)
{
    public static DataMetadataBudget Default => new(WindowsDataMetadataInventory.MaximumEntries,
        WindowsDataMetadataInventory.MaximumDepth, WindowsDataMetadataInventory.MaximumTraversalSeconds);

    public bool IsValid => Entries is >= 1 and <= WindowsDataMetadataInventory.MaximumEntries &&
        Depth is >= 1 and <= WindowsDataMetadataInventory.MaximumDepth &&
        Seconds is >= 1 and <= WindowsDataMetadataInventory.MaximumTraversalSeconds;
}

/// <summary>Read-only, aggregate, explicitly scoped inventory of a fixed non-Windows volume.</summary>
public static class WindowsDataMetadataInventory
{
    public const int MaximumRoots = 4;
    public const int MaximumEntries = 20_000;
    public const int MaximumDepth = 12;
    public const int MaximumTraversalSeconds = WindowsFileTraversal.MaximumTraversalSeconds;
    public const int DirectoryCandidateBudget = 256;
    public const int DirectoryRetainedFileBudget = 64;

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

    public static OperationRequest Request(Guid operation, string root, DataMetadataBudget? budget = null)
    {
        var limits = budget ?? DataMetadataBudget.Default;
        if (operation == Guid.Empty || !TryNormalizeRoot(root, out var canonical) || !limits.IsValid)
            throw new ArgumentException("Expected a bounded explicit local data root and valid limits.");
        string resource = FormattableString.Invariant(
            $"{canonical}|data-volume-inventory|depth={limits.Depth}|seconds={limits.Seconds}|type=metadata");
        return new(new(operation, "19", ScopedOperation.FileMetadata, resource),
            new(OperationBudgetUnit.Items, limits.Entries));
    }

    public static (string Coverage, DataMetadataSummary? Summary) Read(IScopedOperationAuthorizer authorizer,
        Guid operation, string root, CancellationToken token, Action<DataMetadataProgress>? progress = null,
        DataMetadataBudget? budget = null, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(authorizer);
        token.ThrowIfCancellationRequested();
        var limits = budget ?? DataMetadataBudget.Default;
        var request = Request(operation, root, limits);
        if (authorizer.TryCharge(request).Decision != OperationConsentResult.Approved)
            return ("NotAuthorized", null);
        token.ThrowIfCancellationRequested();
        _ = TryNormalizeRoot(root, out string canonical);
        var clock = timeProvider ?? TimeProvider.System;
        long started = clock.GetTimestamp();
        try
        {
            using var boundary = WindowsDirectoryBoundary.OpenApprovedDataRoot(canonical);
            if (boundary is null) return ("WindowsVolumeExcluded", null);
            var result = Summarize((relative, limit, ct) => boundary.ReadEntriesBelow(relative, limit, ct).Entries,
                limits.Depth, limits.Entries, token, progress, clock, limits.Seconds, started);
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
        Action<DataMetadataProgress>? progress = null,
        TimeProvider? timeProvider = null, int maximumSeconds = MaximumTraversalSeconds,
        long? startedTimestamp = null)
    {
        ArgumentNullException.ThrowIfNull(enumerate);
        if (!new DataMetadataBudget(maximumEntries, maximumDepth, maximumSeconds).IsValid)
            throw new ArgumentOutOfRangeException(nameof(maximumEntries), "Expected bounded traversal limits.");
        int protectedCount = 0;
        int examinedCandidates = 0, omittedFiles = 0, saturatedWindows = 0;
        int denied = 0, missing = 0, ioFailure = 0;
        var clock = timeProvider ?? TimeProvider.System;
        long started = startedTimestamp ?? clock.GetTimestamp();
        bool timeLimited = false;
        bool Expired() => timeLimited |= clock.GetElapsedTime(started) >= TimeSpan.FromSeconds(maximumSeconds);
        var sample = WindowsFileTraversal.Walk((path, limit, ct) => Guarded(path, limit, ct),
            maximumDepth, maximumEntries, token, progress, timeProvider: clock,
            maximumSeconds: maximumSeconds, startedTimestamp: started);
        Expired();
        int files = 0, folders = 0;
        var counts = new Dictionary<IisEntryPurpose, (int Files, int Folders)>();
        foreach (var row in sample.Entries)
        {
            token.ThrowIfCancellationRequested();
            if (row.IsReparsePoint) continue;
            var name = row.RelativePath[(row.RelativePath.LastIndexOf('\\') + 1)..].ToLowerInvariant();
            var purpose = MetadataPurpose(name, row.IsDirectory);
            var (fileCount, folderCount) = counts.GetValueOrDefault(purpose);
            if (row.IsDirectory) { folders++; counts[purpose] = (fileCount, folderCount + 1); }
            else { files++; counts[purpose] = (fileCount + 1, folderCount); }
        }

        return new(sample.ExaminedEntries, files, folders, sample.UnreadableDirectories + denied + missing + ioFailure,
            sample.RejectedNames - protectedCount, sample.ReparsePoints, protectedCount,
            sample.DepthLimitedDirectories, sample.EntryLimitReached || examinedCandidates == maximumEntries,
            Array.AsReadOnly(counts.OrderBy(pair => pair.Key)
                .Select(pair => new IisEntryPurposeCount(pair.Key, pair.Value.Files, pair.Value.Folders)).ToArray()))
        {
            CandidateEntriesExamined = examinedCandidates,
            KnownOmittedFileEntries = omittedFiles,
            SaturatedDirectoryCandidateWindows = saturatedWindows,
            DeniedDirectories = sample.DeniedDirectories + denied,
            MissingDirectories = sample.MissingDirectories + missing,
            IoFailureDirectories = sample.IoFailureDirectories + ioFailure,
            TimeLimitReached = sample.TimeLimitReached || timeLimited
        };

        IEnumerable<FileTraversalEntry> Guarded(string relative, int walkerLimit, CancellationToken ct)
        {
            int cap = Math.Min(DirectoryCandidateBudget, Math.Min(walkerLimit, maximumEntries - examinedCandidates));
            if (cap <= 0 || Expired()) yield break; // No more provider calls after exhausting the root's authorized budget.
            var structural = new List<(FileTraversalEntry Entry, bool Protected)>();
            var candidates = new List<(FileTraversalEntry Entry, int Rank)>();
            int fetched = 0;
            try
            {
                using var reader = enumerate(relative, cap, ct).GetEnumerator();
                while (fetched < cap && !Expired())
                {
                    ct.ThrowIfCancellationRequested();
                    if (!reader.MoveNext()) break;
                    ct.ThrowIfCancellationRequested();
                    var entry = reader.Current;
                    examinedCandidates++;
                    ++fetched;
                    bool directory = entry.Attributes.HasFlag(FileAttributes.Directory);
                    bool reparse = entry.Attributes.HasFlag(FileAttributes.ReparsePoint);
                    if (directory && IsProtected(entry.Name))
                    {
                        structural.Add((new(string.Empty, true), true)); // Keep the existing rejected-path sentinel.
                    }
                    else if (directory || reparse || !WindowsFileScope.IsSafeComponent(entry.Name))
                    {
                        structural.Add((new(entry.Name, directory, reparse), false));
                    }
                    else
                    {
                        candidates.Add((new(entry.Name, false), FilePriority(entry.Name)));
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                // Preserve the observations already obtained from this bounded window.
                if (ex is UnauthorizedAccessException or System.Security.SecurityException) denied++;
                else if (ex is DirectoryNotFoundException or FileNotFoundException) missing++;
                else ioFailure++;
            }
            ct.ThrowIfCancellationRequested();
            Expired();

            // Equality is intentionally conservative: no extra read is allowed to prove end of directory.
            if (fetched == cap) saturatedWindows++;
            int retained = Math.Min(DirectoryRetainedFileBudget, candidates.Count);
            omittedFiles += candidates.Count - retained;
            foreach (var (entry, isProtected) in structural)
            {
                if (isProtected) protectedCount++;
                yield return entry;
            }
            foreach (var candidate in candidates.OrderBy(item => item.Rank)
                .ThenBy(item => item.Entry.Name, StringComparer.OrdinalIgnoreCase)
                .ThenBy(item => item.Entry.Name, StringComparer.Ordinal).Take(retained))
                yield return candidate.Entry;
        }
    }

    private static int FilePriority(string name)
    {
        name = name.ToLowerInvariant();
        string extension = Path.GetExtension(name);
        if (MetadataPurpose(name, false) == IisEntryPurpose.Configuration)
            return 0;
        return extension switch
        {
            ".txt" or ".md" or ".rst" => 1,
            ".log" or ".etl" or ".cs" or ".csproj" or ".ts" => 2,
            ".zip" or ".7z" or ".tar" or ".gz" or ".rar" or ".mp3" or ".flac" or ".wav" or
                ".mp4" or ".mkv" or ".avi" or ".mov" or ".png" or ".jpg" or ".jpeg" or ".webp" or ".gif" => 4,
            _ => 3
        };
    }

    private static IisEntryPurpose MetadataPurpose(string name, bool directory) =>
        !directory && Path.GetExtension(name) is (".settings" or ".properties" or ".cnf")
            ? IisEntryPurpose.Configuration
            : WindowsIisFolderMetadataReader.GuessPurpose(name, directory);

    private static bool IsProtected(string value) =>
        value.Equals("System Volume Information", StringComparison.OrdinalIgnoreCase) ||
        value.Equals("$RECYCLE.BIN", StringComparison.OrdinalIgnoreCase) ||
        value.Equals("Recovery", StringComparison.OrdinalIgnoreCase) ||
        value.Equals("Windows", StringComparison.OrdinalIgnoreCase);
}
