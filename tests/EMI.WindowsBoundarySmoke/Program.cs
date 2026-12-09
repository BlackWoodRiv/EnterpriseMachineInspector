using EMI.Application;
using EMI.Domain;
using EMI.Infrastructure.Windows.Collectors;
using EMI.Infrastructure.Windows.Security;

if (args is not [var ownedRoot])
    throw new ArgumentException("Expected the disposable fixture root.");

string approved = Path.Combine(ownedRoot, "approved");
string outside = Path.Combine(ownedRoot, "outside", "child");
string nested = Path.Combine(approved, "ordinary", "child");
string junction = Path.Combine(approved, "junction");
string ancestor = Path.Combine(approved, "ordinary");
string moved = Path.Combine(approved, "moved");

using (WindowsDirectoryBoundary.OpenApprovedRoot(nested))
using (WindowsDirectoryBoundary.OpenApprovedRoot(outside))
{
    Reject<IOException>(junction);
    Reject<IOException>(Path.Combine(junction, "child"));
    Reject<ArgumentException>($@"{approved}\ordinary\..");
    try
    {
        Directory.Move(ancestor, moved);
        throw new InvalidOperationException("An opened ancestor could be renamed.");
    }
    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
    {
        // The open chain omits delete sharing.
    }
}

VerifyListing(approved, nested, outside);
VerifyConsent(approved);
Directory.Move(ancestor, moved);
Console.WriteLine("Pinned approved Windows directories and rejected final and intermediate junctions.");

static void VerifyListing(string approved, string nested, string outside)
{
    using var root = WindowsDirectoryBoundary.OpenApprovedRoot(approved);
    WindowsDirectoryListing limited = root.ReadEntries(1);
    Require(limited is { Entries.Count: 1, EntryLimitReached: true }, "The entry limit was not enforced.");

    WindowsDirectoryListing all = root.ReadEntries(10);
    Require(all is { Entries.Count: 2, EntryLimitReached: false }, "A restarted read did not list both entries.");
    Require(all.Entries.Any(entry => entry.Name == "ordinary" && entry.Attributes.HasFlag(FileAttributes.Directory)),
        "An immediate directory was missing.");
    Require(all.Entries.Any(entry => entry.Name == "junction" && entry.Attributes.HasFlag(FileAttributes.ReparsePoint)),
        "The junction was not returned as reparse metadata.");

    using var child = WindowsDirectoryBoundary.OpenApprovedRoot(nested);
    Require(child.ReadEntries(10) is { Entries.Count: 0, EntryLimitReached: false },
        "An empty directory should produce a complete empty listing.");

    string[] names = Enumerable.Range(0, 160).Select(i => $"{i:D3}-{new string('x', 100)}.txt").ToArray();
    foreach (string name in names)
        File.WriteAllBytes(Path.Combine(nested, name), []);

    WindowsDirectoryListing files = child.ReadEntries(200);
    Require(!files.EntryLimitReached && files.Entries.Count == names.Length &&
        files.Entries.Select(entry => entry.Name).ToHashSet().SetEquals(names),
        "The bounded native batches did not return every file name.");

    File.WriteAllBytes(Path.Combine(outside, "outside-sentinel"), []);
    var walked = WindowsFileTraversal.Walk(root, 3, 250, default);
    Require(walked is { ExaminedEntries: 163, ReparsePoints: 1, UnreadableDirectories: 0,
            EntryLimitReached: false } &&
        walked.Entries.Count == 163 &&
        walked.Entries.Any(entry => entry.RelativePath == @"ordinary\child\" + names[0]) &&
        walked.Entries.All(entry => !entry.RelativePath.EndsWith("outside-sentinel", StringComparison.Ordinal)),
        "Native traversal did not remain beneath the pinned root.");
    var limitedWalk = WindowsFileTraversal.Walk(root, 3, 7, default);
    Require(limitedWalk is { ExaminedEntries: 7, Entries.Count: 7, EntryLimitReached: true },
        "Native traversal did not share the global entry limit with descendants.");
    var shallowWalk = WindowsFileTraversal.Walk(root, 1, 250, default);
    Require(shallowWalk is { Entries.Count: 2, DepthLimitedDirectories: 1, ReparsePoints: 1 },
        "Native traversal did not enforce the depth limit.");
    RejectAction<IOException>(() => root.ReadEntriesBelow(@"junction\child", 20, default));
    RejectAction<ArgumentException>(() => root.ReadEntriesBelow(@"ordinary\..", 20, default));

    using var cancellation = new CancellationTokenSource();
    cancellation.Cancel();
    try
    {
        child.ReadEntries(200, cancellation.Token);
        throw new InvalidOperationException("The read did not honor cancellation.");
    }
    catch (OperationCanceledException error) when (error.CancellationToken == cancellation.Token)
    {
    }
}

static void VerifyConsent(string approved)
{
    var clock = TimeProvider.System;
    var now = clock.GetUtcNow();
    var scanId = Guid.NewGuid();
    var request = WindowsScopedMetadataTraversal.CreateRequest(scanId, approved, 1, 8);
    var approval = new OperationApproval(Guid.NewGuid(), request.Scope, request.Budget, now, now.AddMinutes(10));
    var consent = new ScanOperationConsent(scanId, [approval], clock);
    var traversal = new WindowsScopedMetadataTraversal();

    Require(traversal.Walk(consent, scanId, Path.Combine(approved, "absent-fixture"), 1, 8, default)
        is { Audit.Decision: OperationConsentResult.RequiresConsent, Traversal: null },
        "An unapproved path must be denied before a native open.");
    Require(traversal.Walk(consent, scanId, approved, 2, 8, default)
        is { Audit.Decision: OperationConsentResult.RequiresConsent, Traversal: null },
        "An unapproved depth must be denied before native traversal.");
    var accepted = traversal.Walk(consent, scanId, approved, 1, 8, default);
    Require(accepted is
        { Audit.Decision: OperationConsentResult.Approved, Traversal: { Entries.Count: 2, ReparsePoints: 1 } } &&
        accepted.Audit.ConsentId == approval.ConsentId,
        "An exact approval should reach native traversal without following the junction.");
    Require(traversal.Walk(consent, scanId, approved, 1, 1, default)
        is { Audit.Decision: OperationConsentResult.BudgetExceeded, Traversal: null },
        "A spent approval must not reopen the root.");
}

static void Require(bool condition, string message)
{
    if (!condition)
        throw new InvalidOperationException(message);
}

static void Reject<TException>(string path) where TException : Exception =>
    RejectAction<TException>(() =>
    {
        using var rejected = WindowsDirectoryBoundary.OpenApprovedRoot(path);
    });

static void RejectAction<TException>(Action action) where TException : Exception
{
    try
    {
        action();
    }
    catch (TException)
    {
        return;
    }
    throw new InvalidOperationException("The fixture path was expected to be rejected.");
}
