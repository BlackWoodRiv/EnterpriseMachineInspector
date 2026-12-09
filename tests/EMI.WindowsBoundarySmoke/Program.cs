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

VerifyListing(approved, nested);
Directory.Move(ancestor, moved);
Console.WriteLine("Pinned approved Windows directories and rejected final and intermediate junctions.");

static void VerifyListing(string approved, string nested)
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

    string[] names = Enumerable.Range(0, 160).Select(i => $"{i:D3}-{new string('x', 100)}.txt").ToArray();
    foreach (string name in names)
        File.WriteAllBytes(Path.Combine(nested, name), []);

    using var child = WindowsDirectoryBoundary.OpenApprovedRoot(nested);
    WindowsDirectoryListing files = child.ReadEntries(200);
    Require(!files.EntryLimitReached && files.Entries.Select(entry => entry.Name).ToHashSet().SetEquals(names),
        "The bounded native batches did not return every file name.");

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

static void Require(bool condition, string message)
{
    if (!condition)
        throw new InvalidOperationException(message);
}

static void Reject<TException>(string path) where TException : Exception
{
    try
    {
        using var rejected = WindowsDirectoryBoundary.OpenApprovedRoot(path);
    }
    catch (TException)
    {
        return;
    }
    throw new InvalidOperationException("The fixture path was expected to be rejected.");
}
