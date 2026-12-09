using EMI.Infrastructure.Windows.Collectors;

internal static class WindowsFileTraversalTests
{
    internal static void Run(Action<bool, string> check)
    {
        var opened = new List<string>();
        var requestedRemaining = new List<int>();
        IEnumerable<FileTraversalEntry> Enumerate(string path, int remaining, CancellationToken token)
        {
            opened.Add(path);
            requestedRemaining.Add(remaining);
            if (path.Length == 0)
            {
                yield return new("nested", IsDirectory: true);
                yield return new("junction", IsDirectory: true, IsReparsePoint: true);
                yield return new("blocked", IsDirectory: true);
                yield return new("other", IsDirectory: true);
                yield return new(@"fake\child", IsDirectory: true);
                yield return new("..", IsDirectory: true);
                yield return new("stream:secret", IsDirectory: false);
            }
            else if (path == "nested")
            {
                yield return new("known.txt", IsDirectory: false);
                yield return new("deeper", IsDirectory: true);
            }
            else if (path == "blocked")
            {
                yield return new("prior.txt", IsDirectory: false);
                throw new UnauthorizedAccessException("synthetic read denial");
            }
            else if (path == "other")
            {
                yield return new("remaining.txt", IsDirectory: false);
            }
            else
            {
                throw new InvalidOperationException("The provider was called outside the tested scope.");
            }
        }

        var result = WindowsFileTraversal.Walk(Enumerate, 2, 20, default);
        check(opened.SequenceEqual(["", "nested", "blocked", "other"]),
            "Enumeration refuses reparse descent, invalid child names and directories beyond the depth limit");
        check(requestedRemaining.SequenceEqual([20, 13, 11, 10]),
            "Each provider request gets the remaining global entry budget");
        check(result is { ExaminedEntries: 11, RejectedNames: 3, ReparsePoints: 1, UnreadableDirectories: 1,
                DepthLimitedDirectories: 1, EntryLimitReached: false } && result.Entries.Count == 8,
            "Traversal accounts for invalid entries, denied directories, reparse points and depth exclusions");
        check(result.Entries.Any(entry => entry.RelativePath == @"blocked\prior.txt") &&
            result.Entries.Any(entry => entry.RelativePath == @"other\remaining.txt"),
            "A denial preserves earlier evidence and independent siblings");
        check(result.Entries.Single(entry => entry.RelativePath == "junction").IsReparsePoint,
            "A skipped link remains visible as metadata");

        int moves = 0;
        IEnumerable<FileTraversalEntry> CountMoves(string _, int __, CancellationToken ___)
        {
            moves++;
            yield return new("..", IsDirectory: true);
            moves++;
            yield return new("directory", IsDirectory: true);
            throw new InvalidOperationException("Traversal performed an extra read after the entry limit.");
        }
        var capped = WindowsFileTraversal.Walk(CountMoves, 2, 2, default);
        check(capped is { EntryLimitReached: true, ExaminedEntries: 2, RejectedNames: 1 } && moves == 2,
            "The budget counts rejected entries and stops before another provider read");

        using var cancellation = new CancellationTokenSource();
        IEnumerable<FileTraversalEntry> CancelRead(string _, int __, CancellationToken token)
        {
            cancellation.Cancel();
            yield return new("pending.txt", IsDirectory: false);
            throw new InvalidOperationException("Traversal read another entry after cancellation.");
        }
        try
        {
            WindowsFileTraversal.Walk(CancelRead, 1, 10, cancellation.Token);
            check(false, "Cancelled traversal must stop");
        }
        catch (OperationCanceledException error)
        {
            check(error.CancellationToken == cancellation.Token, "Traversal propagates the caller's cancellation");
        }
    }
}
