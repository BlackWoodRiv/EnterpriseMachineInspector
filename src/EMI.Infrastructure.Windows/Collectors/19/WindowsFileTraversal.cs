using System.Security;
using EMI.Infrastructure.Windows.Security;

namespace EMI.Infrastructure.Windows.Collectors;

internal sealed record FileTraversalEntry(string Name, bool IsDirectory, bool IsReparsePoint = false);
internal sealed record FileTraversalObservation(string RelativePath, bool IsDirectory, bool IsReparsePoint);
internal sealed record FileTraversalResult(
    IReadOnlyList<FileTraversalObservation> Entries, int ExaminedEntries, int UnreadableDirectories,
    int RejectedNames, int ReparsePoints, int DepthLimitedDirectories, bool EntryLimitReached);

internal static class WindowsFileTraversal
{
    /// <summary>
    /// Walks one preapproved root using a provider of immediate child entries.
    /// The empty relative path refers to the root. Depth starts at one for its children.
    /// The provider must lazily enumerate and enforce root containment at open time.
    /// </summary>
    internal static FileTraversalResult Walk(
        Func<string, CancellationToken, IEnumerable<FileTraversalEntry>> enumerate,
        int maximumDepth, int maximumEntries, CancellationToken cancellationToken)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumDepth);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumEntries);

        var pending = new Queue<(string Path, int EntryDepth)>();
        pending.Enqueue((string.Empty, 1));
        var entries = new List<FileTraversalObservation>();
        int examined = 0, unreadable = 0, rejected = 0, reparse = 0, depthLimited = 0;

        while (examined < maximumEntries && pending.TryDequeue(out var directory))
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                using var children = enumerate(directory.Path, cancellationToken).GetEnumerator();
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
                        continue;
                    }

                    string path = directory.Path.Length == 0 ? entry.Name : $@"{directory.Path}\{entry.Name}";
                    entries.Add(new(path, entry.IsDirectory, entry.IsReparsePoint));
                    if (entry.IsReparsePoint)
                    {
                        reparse++;
                    }
                    else if (entry.IsDirectory)
                    {
                        if (directory.EntryDepth == maximumDepth)
                            depthLimited++;
                        else
                            pending.Enqueue((path, directory.EntryDepth + 1));
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
            {
                unreadable++;
            }
        }

        cancellationToken.ThrowIfCancellationRequested();
        // Reaching the cap leaves coverage uncertain without another provider read.
        return new(entries, examined, unreadable, rejected, reparse, depthLimited, examined == maximumEntries);
    }
}
