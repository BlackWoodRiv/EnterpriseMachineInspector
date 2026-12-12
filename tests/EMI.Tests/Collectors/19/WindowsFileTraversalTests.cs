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

        var protectedOpened = new List<string>();
        IEnumerable<FileTraversalEntry> ProtectedFixture(string path, int remaining, CancellationToken token)
        {
            protectedOpened.Add(path);
            if (path.Length == 0)
            {
                yield return new("Private", true);
                yield return new("Private-copy", true);
                yield return new("Public", true);
                yield return new("restricted.txt", false);
            }
            else if (path == "Private-copy")
                yield return new("fixture.txt", false);
            else if (path == "Public")
            {
                yield return new("Nested", true);
                yield return new("Sibling", true);
            }
            else if (path == @"Public\Sibling")
                yield return new("fixture.txt", false);
            else
                throw new InvalidOperationException("Protected directory must never be opened.");
        }
        var exclusions = new[] { "private", @"Public\Nested", "restricted.txt" };
        var protectedResult = WindowsFileTraversal.Walk(ProtectedFixture, 3, 20, default,
            protectedRelativePaths: exclusions);
        check(protectedOpened.SequenceEqual(["", "Private-copy", "Public", @"Public\Sibling"]),
            "Protected subtrees are excluded before descent while similarly named siblings remain independent");
        check(protectedResult is { ProtectedEntries: 3, ExaminedEntries: 8, RejectedNames: 0 } &&
            protectedResult.Entries.Count == 5,
            "Protected entries consume budget but remain distinct from invalid names and retained evidence");
        check(!protectedResult.Entries.Any(e => e.RelativePath.Equals("Private", StringComparison.OrdinalIgnoreCase) ||
            e.RelativePath.StartsWith(@"Private\", StringComparison.OrdinalIgnoreCase) ||
            e.RelativePath.Equals(@"Public\Nested", StringComparison.OrdinalIgnoreCase) ||
            e.RelativePath.Equals("restricted.txt", StringComparison.OrdinalIgnoreCase)),
            "No protected entry appears in retained observations");
        protectedOpened.Clear();
        var protectedCap = WindowsFileTraversal.Walk(ProtectedFixture, 3, 1, default,
            protectedRelativePaths: exclusions);
        check(protectedCap is { ProtectedEntries: 1, ExaminedEntries: 1, EntryLimitReached: true } &&
            protectedCap.Entries.Count == 0 && protectedOpened.SequenceEqual([""]),
            "Exclusions still consume the global candidate budget");
        foreach (string invalid in new[] { "", @"..\Private", @"D:\Private", @"Public\\Nested", "Public/Nested" })
        {
            protectedOpened.Clear();
            try
            {
                WindowsFileTraversal.Walk(ProtectedFixture, 3, 20, default,
                    protectedRelativePaths: new[] { invalid });
                check(false, "Invalid exclusion syntax must be rejected");
            }
            catch (ArgumentException error)
            {
                check(error.ParamName == "protectedRelativePaths" && protectedOpened.Count == 0,
                    "Invalid exclusion syntax fails before provider access");
            }
        }

        var failureOpened = new List<string>();
        IEnumerable<FileTraversalEntry> Failures(string path, int remaining, CancellationToken token)
        {
            failureOpened.Add(path);
            if (path.Length == 0)
            {
                yield return new("denied", true);
                yield return new("missing", true);
                yield return new("io", true);
                yield return new("sibling", true);
            }
            else if (path == "denied")
                throw new UnauthorizedAccessException("synthetic");
            else if (path == "missing")
                throw new DirectoryNotFoundException("synthetic");
            else if (path == "io")
                throw new IOException("synthetic");
            else if (path == "sibling")
                yield return new("fixture.txt", false);
        }
        var failureResult = WindowsFileTraversal.Walk(Failures, 2, 20, default);
        check(failureResult is { UnreadableDirectories: 3, DeniedDirectories: 1, MissingDirectories: 1, IoFailureDirectories: 1 } &&
            failureResult.Entries.Any(e => e.RelativePath == @"sibling\fixture.txt"),
            "Read failures preserve separate counts and independent sibling evidence");

        var deadlineClock = new TraversalClock();
        int deadlineReads = 0;
        IEnumerable<FileTraversalEntry> TimedFixture(string path, int remaining, CancellationToken token)
        {
            deadlineReads++;
            yield return new("first.txt", false);
            deadlineReads++;
            deadlineClock.Advance(TimeSpan.FromSeconds(30));
            yield return new("second.txt", false);
            throw new InvalidOperationException("Traversal started another read after its time budget.");
        }
        var timed = WindowsFileTraversal.Walk(TimedFixture, 2, 20, default, timeProvider: deadlineClock);
        check(timed is { TimeLimitReached: true, ExaminedEntries: 2, EntryLimitReached: false } &&
            timed.Entries.Count == 2 && deadlineReads == 2,
            "Cooperative deadline preserves completed evidence and prevents the next provider read");

        var shortClock = new TraversalClock();
        int shortReads = 0;
        IEnumerable<FileTraversalEntry> ShortFixture(string path, int remaining, CancellationToken token)
        {
            shortReads++;
            yield return new("first.txt", false);
            shortReads++;
            shortClock.Advance(TimeSpan.FromSeconds(2));
            yield return new("second.txt", false);
            throw new InvalidOperationException("Provider called after the reduced deadline.");
        }
        var shortened = WindowsFileTraversal.Walk(ShortFixture, 2, 20, default,
            timeProvider: shortClock, maximumSeconds: 2);
        check(shortened.TimeLimitReached && shortReads == 2,
            "An operator-reduced deadline stops subsequent provider reads");
        var alreadyStarted = new TraversalClock();
        long started = alreadyStarted.GetTimestamp();
        alreadyStarted.Advance(TimeSpan.FromSeconds(2));
        int expiredReads = 0;
        IEnumerable<FileTraversalEntry> ExpiredFixture(string path, int remaining, CancellationToken token)
        {
            expiredReads++;
            yield return new("unexpected.txt", false);
        }
        var expired = WindowsFileTraversal.Walk(ExpiredFixture, 1, 5, default,
            timeProvider: alreadyStarted, maximumSeconds: 2, startedTimestamp: started);
        check(expired.TimeLimitReached && expiredReads == 0,
            "Root opening time counts against the same deadline");
        var budget = new DataMetadataBudget(5, 2, 2);
        var scan = Guid.NewGuid();
        var request = WindowsDataMetadataInventory.Request(scan, @"D:\Owned", budget);
        check(budget.IsValid && !default(DataMetadataBudget).IsValid &&
            !new DataMetadataBudget(20_001, 2, 2).IsValid &&
            !new DataMetadataBudget(5, 13, 2).IsValid &&
            !new DataMetadataBudget(5, 2, 31).IsValid, "Budget limits cannot be increased or set to zero");
        check(request.Scope.ResourceId.EndsWith("|depth=2|seconds=2|type=metadata", StringComparison.Ordinal) &&
            request.Budget.Limit == 5, "The exact depth, time, type and item allowance enter the authorized request");
        check(WindowsDataMetadataInventory.Request(scan, @"D:\Owned", budget with { Depth = 3 }).Scope != request.Scope &&
            WindowsDataMetadataInventory.Request(scan, @"D:\Owned", budget with { Seconds = 3 }).Scope != request.Scope,
            "Changing time or depth cannot reuse the same approval scope");
        var now = DateTimeOffset.UtcNow;
        var approval = new EMI.Domain.OperationApproval(Guid.NewGuid(), request.Scope, request.Budget, now, now.AddMinutes(1));
        var authorizer = new EMI.Application.ScanOperationConsent(scan, [approval], TimeProvider.System);
        check(authorizer.TryCharge(WindowsDataMetadataInventory.Request(scan, @"D:\Owned",
            budget with { Entries = 6 })).Decision == EMI.Domain.OperationConsentResult.BudgetExceeded &&
            authorizer.TryCharge(WindowsDataMetadataInventory.Request(scan, @"D:\Owned",
                budget with { Seconds = 3 })).Decision == EMI.Domain.OperationConsentResult.RequiresConsent &&
            authorizer.TryCharge(request).Decision == EMI.Domain.OperationConsentResult.Approved &&
            authorizer.TryCharge(request).Decision == EMI.Domain.OperationConsentResult.BudgetExceeded,
            "Reduced per-root allowance is cumulative and bound to the exact approved scope");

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

    private sealed class TraversalClock : TimeProvider
    {
        private long ticks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => ticks;
        public void Advance(TimeSpan duration) => ticks += duration.Ticks;
    }

}
