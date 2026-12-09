using System.Globalization;
using EMI.Abstractions;
using EMI.Domain;
using EMI.Infrastructure.Windows.Security;

namespace EMI.Infrastructure.Windows.Collectors;

internal sealed record AuthorizedFileTraversal(OperationConsentAudit Audit, FileTraversalResult? Traversal);

internal sealed class WindowsScopedMetadataTraversal
{
    private readonly Func<string, int, int, CancellationToken, FileTraversalResult> walk;

    internal WindowsScopedMetadataTraversal() : this(WalkNative)
    {
    }

    internal WindowsScopedMetadataTraversal(Func<string, int, int, CancellationToken, FileTraversalResult> walk) =>
        this.walk = walk;

    internal static OperationRequest CreateRequest(Guid scanId, string root, int maximumDepth, int maximumEntries) =>
        BuildRequest(scanId, root, maximumDepth, maximumEntries).Request;

    internal AuthorizedFileTraversal Walk(IScopedOperationAuthorizer authorizer, Guid scanId, string root,
        int maximumDepth, int maximumEntries, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var (canonicalRoot, request) = BuildRequest(scanId, root, maximumDepth, maximumEntries);
        var audit = authorizer.TryCharge(request);
        if (audit.Decision != OperationConsentResult.Approved)
            return new(audit, null);

        cancellationToken.ThrowIfCancellationRequested();
        return new(audit, walk(canonicalRoot, maximumDepth, maximumEntries, cancellationToken));
    }

    private static (string Root, OperationRequest Request) BuildRequest(
        Guid scanId, string root, int maximumDepth, int maximumEntries)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumDepth);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumEntries);
        if (scanId == Guid.Empty)
            throw new ArgumentException("A scan identifier is required.", nameof(scanId));
        if (!WindowsFileScope.TryNormalizeRoot(root, out var canonicalRoot))
            throw new ArgumentException("Expected a Windows drive path.", nameof(root));

        // A pipe is forbidden in Windows paths, so the depth cannot be confused with a path component.
        string resource = string.Create(CultureInfo.InvariantCulture, $"{canonicalRoot}|depth={maximumDepth}");
        return (canonicalRoot, new(new(scanId, "19", ScopedOperation.FileMetadata, resource),
            new(OperationBudgetUnit.Items, maximumEntries)));
    }

    private static FileTraversalResult WalkNative(string root, int maximumDepth, int maximumEntries,
        CancellationToken cancellationToken)
    {
        using var directory = WindowsDirectoryBoundary.OpenApprovedRoot(root);
        return WindowsFileTraversal.Walk(directory, maximumDepth, maximumEntries, cancellationToken);
    }
}
