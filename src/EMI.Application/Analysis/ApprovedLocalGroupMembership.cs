using EMI.Domain;

namespace EMI.Application.Analysis;

public enum LocalMemberKind { User, Group }
public enum LocalMembershipCoverage { Complete, Truncated, AccessDenied, Unavailable }
public sealed record LocalMembershipApproval(Guid Scope, Guid RootGroup, IReadOnlyList<Guid> ApprovedNestedGroups, int MaxDepth);
public sealed record LocalMemberBinding(Guid Scope, string Sid, Guid Principal, LocalMemberKind Kind);
public readonly record struct LocalMemberClaim(Guid Reference, string Sid);
public sealed record LocalMembershipSnapshot(Guid Scope, Guid Group, LocalMembershipCoverage Coverage,
    IReadOnlyList<LocalMemberClaim> Claims);

/// <summary>Matches supplied approved local SID evidence and follows bounded supplied group rows only.</summary>
public static class ApprovedLocalGroupMembership
{
    private const int MaximumGroups = 64, MaximumRows = 2048, MaximumDepth = 4;
    private const string ScopeText = "Approved supplied local membership only. Nested limits are explicit; no domain, account lookup or access decision.";

    public static Collection Project(LocalMembershipApproval approval, IReadOnlyList<LocalMembershipSnapshot> snapshots,
        IReadOnlyList<LocalMemberBinding> bindings, DateTimeOffset evidenceAt)
    {
        ArgumentNullException.ThrowIfNull(approval);
        ArgumentNullException.ThrowIfNull(snapshots);
        ArgumentNullException.ThrowIfNull(bindings);
        if (approval.Scope == Guid.Empty || approval.RootGroup == Guid.Empty || approval.ApprovedNestedGroups is null ||
            approval.ApprovedNestedGroups.Count >= MaximumGroups || approval.MaxDepth is < 0 or > MaximumDepth ||
            evidenceAt == default || snapshots.Count > MaximumGroups || bindings.Count > MaximumRows)
            return new(RunStatus.Partial, ScopeText, [], "LocalMembershipScopeOrLimit");
        var approved = approval.ApprovedNestedGroups.ToHashSet();
        if (approved.Count != approval.ApprovedNestedGroups.Count || approved.Contains(Guid.Empty))
            return new(RunStatus.Partial, ScopeText, [], "LocalMembershipScopeOrLimit");
        approved.Add(approval.RootGroup);

        var scoped = snapshots.Where(row => row is not null && row.Scope == approval.Scope && approved.Contains(row.Group))
            .ToLookup(row => row.Group);
        var sidIndex = bindings.Where(row => row is not null && row.Scope == approval.Scope && CanonicalWindowsSid.IsDecimal(row.Sid))
            .ToLookup(row => row.Sid, StringComparer.Ordinal);
        var pending = new Queue<(Guid Group, int Depth)>();
        var nestedEdges = new Dictionary<Guid, HashSet<Guid>>();
        var scheduled = new HashSet<Guid> { approval.RootGroup };
        pending.Enqueue((approval.RootGroup, 0));
        var remainingRows = MaximumRows;
        var resolved = new HashSet<(Guid Group, Guid Principal, LocalMemberKind Kind)>();
        var unresolved = new Dictionary<Guid, string>();
        int depthLimited = 0, notApproved = 0, incompleteSources = 0, invalidRows = 0, observedGroups = 0;
        bool rowLimit = false;
        string rootCoverage = "Missing";
        while (pending.TryDequeue(out var node))
        {
            var candidates = scoped[node.Group].Distinct().Take(2).ToArray();
            LocalMembershipSnapshot? snapshot = candidates.Length == 1 ? candidates[0] : null;
            var rows = snapshot?.Claims;
            string state = candidates.Length switch { 0 => "Missing", 1 => "Invalid", _ => "Ambiguous" };
            if (snapshot is not null && rows is not null && Enum.IsDefined(snapshot.Coverage) &&
                (snapshot.Coverage is LocalMembershipCoverage.Complete or LocalMembershipCoverage.Truncated || rows.Count == 0))
                state = snapshot.Coverage.ToString();
            if (node.Group == approval.RootGroup) rootCoverage = state;
            if (state != "Complete") incompleteSources++;
            if (state is not ("Complete" or "Truncated")) continue;
            if (rows!.Count > remainingRows)
            {
                rowLimit = true;
                break;
            }
            observedGroups++;
            remainingRows -= rows.Count;
            invalidRows += rows.Count(row => row.Reference == Guid.Empty);
            foreach (var group in rows.Where(row => row.Reference != Guid.Empty).GroupBy(row => row.Reference))
            {
                var sidClaims = group.Select(row => row.Sid).Distinct(StringComparer.Ordinal).Take(2).ToArray();
                if (sidClaims.Length != 1)
                {
                    Note(group.Key, "ConflictingSid");
                    continue;
                }
                string? sid = sidClaims[0];
                if (!CanonicalWindowsSid.IsDecimal(sid))
                {
                    Note(group.Key, "InvalidSid");
                    continue;
                }
                var matched = sidIndex[sid!].Distinct().Take(2).ToArray();
                if (matched.Length != 1 || matched[0].Principal == Guid.Empty || !Enum.IsDefined(matched[0].Kind))
                {
                    Note(group.Key, matched.Length > 1 ? "AmbiguousBinding" : "UnresolvedSid");
                    continue;
                }
                var member = matched[0];
                if (!resolved.Add((node.Group, member.Principal, member.Kind)) || member.Kind != LocalMemberKind.Group)
                    continue;
                if (!approved.Contains(member.Principal))
                {
                    notApproved++;
                    continue;
                }
                if (!scheduled.Contains(member.Principal) && node.Depth >= approval.MaxDepth)
                {
                    depthLimited++;
                    continue;
                }
                if (!nestedEdges.TryGetValue(node.Group, out var edges))
                    nestedEdges.Add(node.Group, edges = []);
                edges.Add(member.Principal);
                if (scheduled.Add(member.Principal))
                    pending.Enqueue((member.Principal, node.Depth + 1));
            }
        }

        // Count DFS back edges in the bounded observed graph, not paths that were never observed.
        var visiting = new HashSet<Guid>();
        var inspected = new HashSet<Guid>();
        int cycles = CountBackEdges(approval.RootGroup);
        bool partial = rowLimit || incompleteSources + unresolved.Count + invalidRows + cycles + notApproved + depthLimited != 0;
        var output = new List<Observation>();
        var at = evidenceAt.ToUniversalTime();
        const string source = "Scoped supplied local group claims and SID bindings";
        const string entity = "local.membership";
        Add(entity, "rootCoverage", rootCoverage);
        Add(entity, "observedGroupCount", observedGroups);
        Add(entity, "resolvedUserEdgeCount", resolved.Count(row => row.Kind == LocalMemberKind.User));
        Add(entity, "resolvedGroupEdgeCount", resolved.Count(row => row.Kind == LocalMemberKind.Group));
        Add(entity, "unresolvedReferenceCount", unresolved.Count);
        Add(entity, "invalidRowCount", invalidRows);
        Add(entity, "incompleteGroupCount", incompleteSources);
        Add(entity, "nestedDepthLimitedCount", depthLimited);
        Add(entity, "nestedNotApprovedCount", notApproved);
        Add(entity, "nestedCycleBackEdgeCount", cycles);
        Add(entity, "rowLimitExceeded", rowLimit);
        foreach (var item in unresolved.OrderBy(item => item.Key))
            Add("local.membership.unresolved:" + item.Key.ToString("N"), "resolution", item.Value);
        return new(partial ? RunStatus.Partial : RunStatus.Success, ScopeText, output.AsReadOnly());

        int CountBackEdges(Guid group)
        {
            if (visiting.Contains(group))
                return 1;
            if (!inspected.Add(group))
                return 0;
            visiting.Add(group);
            int count = nestedEdges.TryGetValue(group, out var edges) ? edges.Order().Sum(CountBackEdges) : 0;
            visiting.Remove(group);
            return count;
        }
        void Note(Guid reference, string reason) =>
            unresolved[reference] = unresolved.TryGetValue(reference, out string? previous) && previous != reason
                ? "ConflictingResolution" : reason;
        void Add(string group, string field, object value) => output.Add(new(group, field, value, source, at,
            EvidenceType: "Inferred", Classification: DataClassification.Restricted));
    }
}
