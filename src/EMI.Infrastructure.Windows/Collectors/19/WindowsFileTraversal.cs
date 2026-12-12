using System.Runtime.CompilerServices;
using System.Security;
using EMI.Infrastructure.Windows.Security;

[assembly: InternalsVisibleTo("EMI.WindowsBoundarySmoke")]

namespace EMI.Infrastructure.Windows.Collectors;

internal sealed record FileTraversalEntry(string Name, bool IsDirectory, bool IsReparsePoint = false);
internal sealed record FileTraversalObservation(string RelativePath, bool IsDirectory, bool IsReparsePoint);
internal sealed record FileTraversalResult(
    IReadOnlyList<FileTraversalObservation> Entries, int ExaminedEntries, int UnreadableDirectories,
    int RejectedNames, int ReparsePoints, int DepthLimitedDirectories, bool EntryLimitReached)
{
    internal int ProtectedEntries { get; init; }
}

internal static class WindowsFileTraversal
{
    internal static string[] FreezeExclusions(IReadOnlyCollection<string>? protectedRelativePaths)
    {
        var exclusions = new HashSet<string>(StringComparer.Ordinal);
        if (protectedRelativePaths is not null)
        {
            if (protectedRelativePaths.Count > 256)
                throw new ArgumentOutOfRangeException(nameof(protectedRelativePaths));
            foreach (string relative in protectedRelativePaths)
            {
                if (relative is null || relative.Length is 0 or > 512 ||
                    !relative.Split('\\').All(WindowsFileScope.IsSafeComponent))
                    throw new ArgumentException("Expected a bounded relative exclusion path.", nameof(protectedRelativePaths));
                exclusions.Add(relative);
            }
        }
        return exclusions.Order(StringComparer.Ordinal).ToArray();
    }

    /// <summary>
    /// Walks metadata under a directory already opened within the caller's approved scope.
    /// </summary>
    internal static FileTraversalResult Walk(WindowsDirectoryBoundary root, int maximumDepth, int maximumEntries,
        CancellationToken cancellationToken, IReadOnlyCollection<string>? protectedRelativePaths = null) =>
        Walk((path, limit, token) => root.ReadEntriesBelow(path, limit, token).Entries.Select(entry =>
                new FileTraversalEntry(entry.Name, entry.Attributes.HasFlag(FileAttributes.Directory),
                    entry.Attributes.HasFlag(FileAttributes.ReparsePoint))),
            maximumDepth, maximumEntries, cancellationToken, protectedRelativePaths: protectedRelativePaths);

    /// <summary>
    /// Walks one preapproved root using a provider of immediate child entries.
    /// The empty relative path refers to the root. Depth starts at one for its children.
    /// The provider receives the remaining entry budget and must enforce root containment at open time.
    /// </summary>
    internal static FileTraversalResult Walk(
        Func<string, int, CancellationToken, IEnumerable<FileTraversalEntry>> enumerate,
        int maximumDepth, int maximumEntries, CancellationToken cancellationToken,
        Action<DataMetadataProgress>? progress = null,
        IReadOnlyCollection<string>? protectedRelativePaths = null)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumDepth);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumEntries);
        var exclusions = new HashSet<string>(FreezeExclusions(protectedRelativePaths), StringComparer.OrdinalIgnoreCase);

        var pending = new Queue<(string Path, int EntryDepth)>();
        pending.Enqueue((string.Empty, 1));
        var entries = new List<FileTraversalObservation>();
        int files = 0, folders = 0;
        int examined = 0, unreadable = 0, rejected = 0, reparse = 0, depthLimited = 0, protectedEntries = 0;

        while (examined < maximumEntries && pending.TryDequeue(out var directory))
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                using var children = enumerate(directory.Path, maximumEntries - examined, cancellationToken).GetEnumerator();
                while (examined < maximumEntries)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (!children.MoveNext())
                        break;
                    cancellationToken.ThrowIfCancellationRequested();
                    examined++;

                    var entry = children.Current;
                    if (!WindowsFileScope.IsSafeComponent(entry.Name))
                    {
                        rejected++;
                        NotifyProgress();
                        continue;
                    }

                    string path = directory.Path.Length == 0 ? entry.Name : $@"{directory.Path}\{entry.Name}";
                    // The exclusion is checked on the complete relative path, not a
                    // string prefix. No excluded entry is retained or queued for descent.
                    if (exclusions.Contains(path))
                    {
                        protectedEntries++;
                        NotifyProgress();
                        continue;
                    }
                    entries.Add(new(path, entry.IsDirectory, entry.IsReparsePoint));
                    if (entry.IsReparsePoint)
                    {
                        reparse++;
                    }
                    else if (entry.IsDirectory)
                    {
                        folders++;
                        if (directory.EntryDepth == maximumDepth)
                            depthLimited++;
                        else
                            pending.Enqueue((path, directory.EntryDepth + 1));
                    }
                    else files++;
                    NotifyProgress();
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
            {
                unreadable++;
            }
        }

        cancellationToken.ThrowIfCancellationRequested();
        if (examined == 0 || examined % 128 != 0)
            progress?.Invoke(new(examined, files, folders));
        // Reaching the cap leaves coverage uncertain without another provider read.
        return new(entries, examined, unreadable, rejected, reparse, depthLimited, examined == maximumEntries)
        { ProtectedEntries = protectedEntries };

        void NotifyProgress()
        {
            if (examined % 128 == 0) progress?.Invoke(new(examined, files, folders));
        }
    }
}
