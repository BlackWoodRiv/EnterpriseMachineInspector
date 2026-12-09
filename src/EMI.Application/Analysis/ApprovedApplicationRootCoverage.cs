namespace EMI.Application.Analysis;

public readonly record struct ApplicationRootPlacement(Guid RootKey, Guid ApplicationKey);

public readonly record struct ApplicationRootCounts(
    int ApprovedRoots, int RootsWithApplications, int DistinctPlacements, int RootsWithMultipleApplications,
    int DuplicatePlacementRows, int OutOfScopeRows, int InvalidPlacementRows,
    bool InvalidApproval = false, bool LimitExceeded = false)
{
    public int RootsWithoutApplicationObservations => ApprovedRoots - RootsWithApplications;
}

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
}
