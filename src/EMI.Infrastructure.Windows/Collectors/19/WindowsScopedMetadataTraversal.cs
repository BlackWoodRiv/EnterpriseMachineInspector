using System.Globalization;
using EMI.Abstractions;
using EMI.Domain;
using EMI.Infrastructure.Windows.Security;

namespace EMI.Infrastructure.Windows.Collectors;

internal sealed record AuthorizedFileTraversal(OperationConsentAudit Audit, FileTraversalResult? Traversal);

internal sealed class WindowsScopedMetadataTraversal
{
    private readonly Func<string, int, int, CancellationToken, IReadOnlyCollection<string>, FileTraversalResult> walk;

    internal WindowsScopedMetadataTraversal() : this(WalkNative)
    {
    }

    internal WindowsScopedMetadataTraversal(Func<string, int, int, CancellationToken, FileTraversalResult> walk)
        : this((root, depth, entries, token, exclusions) => exclusions.Count == 0
            ? walk(root, depth, entries, token)
            : throw new NotSupportedException("The legacy provider does not implement exclusions."))
    {
        ArgumentNullException.ThrowIfNull(walk);
    }

    internal WindowsScopedMetadataTraversal(
        Func<string, int, int, CancellationToken, IReadOnlyCollection<string>, FileTraversalResult> walk) =>
        this.walk = walk ?? throw new ArgumentNullException(nameof(walk));

    internal static OperationRequest CreateRequest(Guid scanId, string root, int maximumDepth, int maximumEntries,
        IReadOnlyCollection<string>? protectedRelativePaths = null) =>
        BuildRequest(scanId, root, maximumDepth, maximumEntries, protectedRelativePaths).Request;

    internal AuthorizedFileTraversal Walk(IScopedOperationAuthorizer authorizer, Guid scanId, string root,
        int maximumDepth, int maximumEntries, CancellationToken cancellationToken,
        IReadOnlyCollection<string>? protectedRelativePaths = null)
    {
        ArgumentNullException.ThrowIfNull(authorizer);
        cancellationToken.ThrowIfCancellationRequested();
        var (canonicalRoot, request, exclusions) = BuildRequest(scanId, root, maximumDepth, maximumEntries,
            protectedRelativePaths);
        var audit = authorizer.TryCharge(request);
        if (audit.Decision != OperationConsentResult.Approved)
            return new(audit, null);

        cancellationToken.ThrowIfCancellationRequested();
        return new(audit, walk(canonicalRoot, maximumDepth, maximumEntries, cancellationToken, Array.AsReadOnly(exclusions)));
    }

    private static (string Root, OperationRequest Request, string[] Exclusions) BuildRequest(
        Guid scanId, string root, int maximumDepth, int maximumEntries,
        IReadOnlyCollection<string>? protectedRelativePaths)
    {
        if (maximumDepth is < 1 or > WindowsDataMetadataInventory.MaximumDepth)
            throw new ArgumentOutOfRangeException(nameof(maximumDepth));
        if (maximumEntries is < 1 or > WindowsDataMetadataInventory.MaximumEntries)
            throw new ArgumentOutOfRangeException(nameof(maximumEntries));
        if (scanId == Guid.Empty)
            throw new ArgumentException("A scan identifier is required.", nameof(scanId));
        if (!WindowsFileScope.TryNormalizeRoot(root, out var canonicalRoot))
            throw new ArgumentException("Expected a Windows drive path.", nameof(root));

        // A pipe is forbidden in Windows paths, so the depth cannot be confused with a path component.
        string resource = string.Create(CultureInfo.InvariantCulture, $"{canonicalRoot}|depth={maximumDepth}");
        var exclusions = WindowsFileTraversal.FreezeExclusions(protectedRelativePaths);
        if (exclusions.Length != 0)
        {
            // Path components forbid pipes. A digest binds the exact frozen policy
            // to consent without inflating the resource identifier with its paths.
            var encoded = new System.Text.UTF8Encoding(false, true).GetBytes(string.Join('|', exclusions));
            resource += "|exclude=" + Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(encoded));
        }
        return (canonicalRoot, new(new(scanId, "19", ScopedOperation.FileMetadata, resource),
            new(OperationBudgetUnit.Items, maximumEntries)), exclusions);
    }

    private static FileTraversalResult WalkNative(string root, int maximumDepth, int maximumEntries,
        CancellationToken cancellationToken, IReadOnlyCollection<string> exclusions)
    {
        using var directory = WindowsDirectoryBoundary.OpenApprovedRoot(root);
        return WindowsFileTraversal.Walk(directory, maximumDepth, maximumEntries, cancellationToken,
            protectedRelativePaths: exclusions);
    }
}
