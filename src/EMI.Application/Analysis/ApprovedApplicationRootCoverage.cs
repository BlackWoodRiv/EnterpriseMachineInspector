namespace EMI.Application.Analysis;

public readonly record struct ApplicationRootPlacement(Guid RootKey, Guid ApplicationKey);

public readonly record struct ApplicationRootCounts(
    int ApprovedRoots, int RootsWithApplications, int DistinctPlacements, int RootsWithMultipleApplications,
    int DuplicatePlacementRows, int OutOfScopeRows, int InvalidPlacementRows,
    bool InvalidApproval = false, bool LimitExceeded = false)
{
    public int RootsWithoutApplicationObservations => ApprovedRoots - RootsWithApplications;
}

public enum ApplicationMarkerCoverage { Observed, Partial, AccessDenied, Unavailable }
public readonly record struct ApplicationRootMarkerEvidence(Guid RootKey, ApplicationMarkerCoverage Coverage, int? Markers);
public readonly record struct ApplicationRootMarkerSummary(
    int RootsWithCompleteMetadata, int RootsWithPartialMetadata, int RootsWithMarkerEvidence,
    int RootsWithObservedNoMarkers, int RootsWithoutObservedMetadata, int RootsAccessDenied,
    int PlacementsOnRootsWithMarkerEvidence, int RejectedMetadataRows, int ConflictingMetadataRoots,
    bool LimitExceeded = false, bool InvalidApproval = false);

/// <summary>Summarizes caller-approved, opaque root observations without reading files or discovering roots.</summary>
public static class ApprovedApplicationRootCoverage
{
    public const int MaximumRoots = 1024;
    public const int MaximumPlacements = 4096;

    /// <summary>
    /// The caller must pass already approved and normalized root identifiers. Deduplication is by
    /// root and application together; the same application at two approved roots is two placements.
    /// No observation at an approved root is not proof that the root is empty.
    /// </summary>
    public static ApplicationRootCounts Summarize(
        IReadOnlyList<Guid> approvedRoots, IReadOnlyList<ApplicationRootPlacement> placements)
    {
        ArgumentNullException.ThrowIfNull(approvedRoots);
        ArgumentNullException.ThrowIfNull(placements);

        if (approvedRoots.Count > MaximumRoots || placements.Count > MaximumPlacements)
            return default(ApplicationRootCounts) with { LimitExceeded = true };
        if (approvedRoots.Contains(Guid.Empty))
            return default(ApplicationRootCounts) with { InvalidApproval = true };

        var roots = approvedRoots.ToHashSet();
        var rows = new HashSet<ApplicationRootPlacement>();
        var byRoot = new Dictionary<Guid, int>();
        int duplicate = 0, outOfScope = 0, invalid = 0;
        foreach (var placement in placements)
        {
            if (placement.RootKey == Guid.Empty || placement.ApplicationKey == Guid.Empty)
                invalid++;
            else if (!roots.Contains(placement.RootKey))
                outOfScope++;
            else if (!rows.Add(placement))
                duplicate++;
            else
                byRoot[placement.RootKey] = byRoot.GetValueOrDefault(placement.RootKey) + 1;
        }

        return new(roots.Count, byRoot.Count, rows.Count, byRoot.Values.Count(count => count > 1),
            duplicate, outOfScope, invalid);
    }
    /// <summary>Associates independently observed aggregate markers with approved declared roots, not individual app identities.</summary>
    public static ApplicationRootMarkerSummary CorrelateMarkers(IReadOnlyList<Guid> approvedRoots,
        IReadOnlyList<ApplicationRootPlacement> placements, IReadOnlyList<ApplicationRootMarkerEvidence> metadata)
    {
        ArgumentNullException.ThrowIfNull(approvedRoots);
        ArgumentNullException.ThrowIfNull(placements);
        ArgumentNullException.ThrowIfNull(metadata);
        if (approvedRoots.Count > MaximumRoots || placements.Count > MaximumPlacements || metadata.Count > MaximumPlacements)
            return new() { LimitExceeded = true };
        var approvedSample = approvedRoots.Take(MaximumRoots + 1).ToArray();
        if (approvedSample.Length > MaximumRoots) return new() { LimitExceeded = true };
        if (approvedSample.Contains(Guid.Empty)) return new() { InvalidApproval = true };
        var allowed = approvedSample.ToHashSet();
        var placementSample = placements.Take(MaximumPlacements + 1).ToArray();
        var metadataSample = metadata.Take(MaximumPlacements + 1).ToArray();
        if (placementSample.Length > MaximumPlacements || metadataSample.Length > MaximumPlacements)
            return new() { LimitExceeded = true };

        var declared = placementSample.Where(item => item.ApplicationKey != Guid.Empty && allowed.Contains(item.RootKey))
            .Distinct().ToLookup(item => item.RootKey);
        var byRoot = new Dictionary<Guid, ApplicationRootMarkerEvidence>();
        var conflicts = new HashSet<Guid>();
        int rejected = 0;
        foreach (var row in metadataSample)
        {
            bool countExpected = row.Coverage is ApplicationMarkerCoverage.Observed or ApplicationMarkerCoverage.Partial;
            if (!allowed.Contains(row.RootKey) || !Enum.IsDefined(row.Coverage) ||
                (countExpected ? row.Markers is not (>= 0 and <= 1024) : row.Markers is not null))
            {
                rejected++;
                continue;
            }

            if (!byRoot.TryAdd(row.RootKey, row) && byRoot[row.RootKey] != row)
                conflicts.Add(row.RootKey);
        }

        int complete = 0, partial = 0, withMarkers = 0, withoutMarkers = 0, denied = 0, linkedPlacements = 0;
        foreach (var root in declared.Select(group => group.Key))
        {
            if (conflicts.Contains(root) || !byRoot.TryGetValue(root, out var item)) continue;
            if (item.Coverage == ApplicationMarkerCoverage.Observed)
            {
                complete++;
                if (item.Markers == 0) withoutMarkers++;
            }
            else if (item.Coverage == ApplicationMarkerCoverage.Partial) partial++;
            else if (item.Coverage == ApplicationMarkerCoverage.AccessDenied) denied++;
            if (item.Markers > 0)
            {
                withMarkers++;
                linkedPlacements += declared[root].Count();
            }
        }
        return new(complete, partial, withMarkers, withoutMarkers, declared.Count - complete - partial, denied,
            linkedPlacements, rejected, conflicts.Count(root => declared.Contains(root)));
    }

}
