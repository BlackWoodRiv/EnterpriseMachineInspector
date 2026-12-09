using EMI.Domain;

namespace EMI.Application.Analysis;

public enum TaskFolderCoverage { Visible, Hidden, AccessDenied, Unavailable }
public readonly record struct TaskFolderClaim(Guid Folder, Guid? Parent, TaskFolderCoverage Coverage);

/// <summary>Traverses bounded supplied folder claims, not the native Task Scheduler.</summary>
public static class ScopedTaskFolderEvidence
{
    private const int MaximumFolders = 1024;
    private const int MaximumRoots = 32;
    private const int MaximumDepth = 16;

    public static Collection Project(IReadOnlyList<Guid> approvedRoots, IReadOnlyList<TaskFolderClaim> claims,
        int maximumDepth, DateTimeOffset evidenceAt)
    {
        ArgumentNullException.ThrowIfNull(approvedRoots);
        ArgumentNullException.ThrowIfNull(claims);
        if (maximumDepth is < 0 or > MaximumDepth)
            throw new ArgumentOutOfRangeException(nameof(maximumDepth));
        if (evidenceAt == default)
            throw new ArgumentOutOfRangeException(nameof(evidenceAt));

        const string guidance = "Supplied scheduled task folder coverage only. No tasks were enumerated or activated.";
        if (approvedRoots.Count > MaximumRoots || claims.Count > MaximumFolders)
            return new(RunStatus.Partial, guidance, [], "TaskFolderEvidenceLimitExceeded");
        var roots = approvedRoots.ToHashSet();
        if (roots.Count == 0 || roots.Contains(Guid.Empty) || roots.Count != approvedRoots.Count)
            return new(RunStatus.Skipped, guidance, [], "InvalidTaskFolderScope");

        int invalid = 0;
        var byFolder = new Dictionary<Guid, TaskFolderClaim>();
        var conflicts = new HashSet<Guid>();
        var childIds = new HashSet<Guid>();
        var edges = new HashSet<(Guid Parent, Guid Child)>();
        foreach (var claim in claims)
        {
            if (claim.Folder == Guid.Empty || claim.Parent == Guid.Empty || claim.Parent == claim.Folder ||
                !Enum.IsDefined(claim.Coverage))
            {
                invalid++;
                if (claim.Folder != Guid.Empty)
                    conflicts.Add(claim.Folder);
                continue;
            }

            if (!byFolder.TryAdd(claim.Folder, claim) && byFolder[claim.Folder] != claim)
                conflicts.Add(claim.Folder);
            if (claim.Parent is Guid parent)
            {
                edges.Add((parent, claim.Folder));
                childIds.Add(claim.Folder);
            }
        }

        var children = edges.ToLookup(edge => edge.Parent, edge => edge.Child);
        var visited = new HashSet<Guid>();
        int visible = 0, hidden = 0, denied = 0, unavailable = 0, ambiguous = 0, cut = 0;
        var queue = new Queue<(Guid Folder, int Depth)>(roots.Order().Select(id => (id, 0)));
        while (queue.TryDequeue(out var next))
        {
            if (!visited.Add(next.Folder))
                continue;
            if (conflicts.Contains(next.Folder) || roots.Contains(next.Folder) && childIds.Contains(next.Folder))
            {
                ambiguous++;
                continue;
            }

            if (!byFolder.TryGetValue(next.Folder, out var claim))
            {
                unavailable++;
                continue;
            }

            switch (claim.Coverage)
            {
                case TaskFolderCoverage.Hidden: hidden++; continue;
                case TaskFolderCoverage.AccessDenied: denied++; continue;
                case TaskFolderCoverage.Unavailable: unavailable++; continue;
                default: visible++; break;
            }

            if (next.Depth == maximumDepth)
            {
                if (children[next.Folder].Any())
                    cut++;
                continue;
            }
            foreach (var child in children[next.Folder].Order())
                queue.Enqueue((child, next.Depth + 1));
        }

        int unvisited = byFolder.Keys.Count(id => !visited.Contains(id));
        bool complete = invalid + hidden + denied + unavailable + ambiguous + cut + unvisited == 0;
        var at = evidenceAt.ToUniversalTime();
        return new(complete ? RunStatus.Success : RunStatus.Partial, guidance,
            [
                Add("approvedRootCount", roots.Count), Add("visibleFolderCount", visible),
                Add("hiddenFolderCount", hidden), Add("accessDeniedFolderCount", denied),
                Add("unavailableFolderCount", unavailable), Add("ambiguousFolderCount", ambiguous),
                Add("depthLimitedVisibleBranches", cut), Add("unvisitedClaimedFolders", unvisited),
                Add("invalidClaimCount", invalid)
            ]);

        Observation Add(string field, int count) =>
            new("task.folderCoverage", field, count, "Scoped supplied folder hierarchy", at, "count",
                EvidenceType: "Inferred", Classification: DataClassification.Restricted);
    }
}
