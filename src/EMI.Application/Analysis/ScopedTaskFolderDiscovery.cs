namespace EMI.Application.Analysis;

/// <summary>One previously authorized child relationship. References are opaque rather than scheduler paths.</summary>
public readonly record struct ApprovedTaskFolderEdge(Guid Parent, Guid Child);

/// <summary>One metadata request, not permission to enumerate tasks or another folder.</summary>
public readonly record struct TaskFolderDiscoveryRequest(Guid Scope, Guid Snapshot, Guid Folder, int Depth,
    int ChildLimit, DateTimeOffset ExpiresAt);

/// <summary>Folder-only coverage and opaque children supplied by an explicitly injected provider.</summary>
public sealed record SuppliedTaskFolderDiscovery(Guid Scope, Guid Snapshot, Guid Folder, DateTimeOffset CapturedAt,
    TaskFolderCoverage Coverage, IReadOnlyList<Guid> Children);

internal static class ScopedTaskFolderDiscovery
{
    internal const int MaximumFolders = 1024;

    internal static async ValueTask<SuppliedTaskFolderSnapshot?> DiscoverAsync(ApprovedTaskFolderScope approval,
        IReadOnlyList<ApprovedTaskFolderEdge> edges,
        Func<TaskFolderDiscoveryRequest, CancellationToken, ValueTask<SuppliedTaskFolderDiscovery?>> probe,
        TimeProvider time, CancellationToken token)
    {
        if (edges.Count > MaximumFolders - approval.ApprovedRoots.Count)
            return null;

        var known = approval.ApprovedRoots.ToHashSet();
        var parents = new Dictionary<Guid, Guid>();
        foreach (var edge in edges)
        {
            token.ThrowIfCancellationRequested();
            if (edge.Parent == Guid.Empty || edge.Child == Guid.Empty || edge.Parent == edge.Child ||
                known.Contains(edge.Child) || !parents.TryAdd(edge.Child, edge.Parent))
                return null;
        }
        var allowedChildren = parents.ToLookup(item => item.Value, item => item.Key);
        var validation = new Queue<Guid>(approval.ApprovedRoots);
        while (validation.TryDequeue(out var parent))
        {
            foreach (var child in allowedChildren[parent])
            {
                if (!known.Add(child))
                    return null;
                validation.Enqueue(child);
            }
        }
        if (known.Count != approval.ApprovedRoots.Count + edges.Count)
            return null;

        var queue = new Queue<(Guid Folder, Guid? Parent, int Depth)>(
            approval.ApprovedRoots.Select(root => (root, (Guid?)null, 0)));
        var claims = new List<TaskFolderClaim>();
        var lastSample = time.GetUtcNow();
        while (queue.TryDequeue(out var next))
        {
            token.ThrowIfCancellationRequested();
            var before = time.GetUtcNow();
            if (before < lastSample || before >= approval.ExpiresAt)
                return null;

            var authorized = allowedChildren[next.Folder].ToArray();
            var request = new TaskFolderDiscoveryRequest(approval.Scope, approval.Snapshot, next.Folder, next.Depth,
                MaximumFolders - 1, approval.ExpiresAt);
            SuppliedTaskFolderDiscovery? observation;
            try
            {
                observation = await probe(request, token).ConfigureAwait(false);
            }
            catch (UnauthorizedAccessException)
            {
                observation = new(approval.Scope, approval.Snapshot, next.Folder, before, TaskFolderCoverage.AccessDenied, []);
            }
            catch (NotSupportedException) { observation = null; }
            catch (IOException) { observation = null; }
            token.ThrowIfCancellationRequested();
            var after = time.GetUtcNow();
            if (after < before || after >= approval.ExpiresAt)
                return null;
            lastSample = after;

            if (observation is null || observation.Scope != approval.Scope || observation.Snapshot != approval.Snapshot ||
                observation.Folder != next.Folder || observation.CapturedAt < before || observation.CapturedAt > after ||
                !Enum.IsDefined(observation.Coverage) || observation.Children is null ||
                observation.Children.Count > request.ChildLimit ||
                (observation.Coverage != TaskFolderCoverage.Visible && observation.Children.Count != 0))
            {
                claims.Add(new(next.Folder, next.Parent, TaskFolderCoverage.Unavailable));
                continue;
            }

            var reported = observation.Children.Take(request.ChildLimit + 1).ToArray();
            if (reported.Length > request.ChildLimit || reported.Contains(Guid.Empty) ||
                (observation.Coverage != TaskFolderCoverage.Visible && reported.Length != 0))
            {
                claims.Add(new(next.Folder, next.Parent, TaskFolderCoverage.Unavailable));
                continue;
            }

            claims.Add(new(next.Folder, next.Parent, observation.Coverage));
            if (observation.Coverage != TaskFolderCoverage.Visible)
                continue;

            var observed = reported.ToHashSet();
            foreach (var child in authorized)
            {
                if (next.Depth >= approval.MaximumDepth || !observed.Contains(child))
                    claims.Add(new(child, next.Folder, TaskFolderCoverage.Unavailable));
                else
                    queue.Enqueue((child, next.Folder, next.Depth + 1));
            }
        }

        token.ThrowIfCancellationRequested();
        var completed = time.GetUtcNow();
        return completed >= lastSample && completed < approval.ExpiresAt
            ? new(approval.Scope, approval.Snapshot, completed, claims.AsReadOnly()) : null;
    }
}
