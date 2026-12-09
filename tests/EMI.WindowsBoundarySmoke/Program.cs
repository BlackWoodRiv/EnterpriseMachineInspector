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

Directory.Move(ancestor, moved);
Console.WriteLine("Pinned approved Windows directories and rejected final and intermediate junctions.");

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
