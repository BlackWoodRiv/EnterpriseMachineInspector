namespace EMI.Application.Analysis;

public sealed record IisVirtualDirectoryClaim(Guid DirectoryKey, Guid? ApplicationKey);
public sealed record IisApplicationPlacement(Guid ApplicationKey, Guid? SiteKey, Guid? PoolKey);

public readonly record struct IisVirtualDirectoryCounts(
    int Linked, int Incomplete, int Ambiguous, int InvalidRows, bool LimitExceeded);

/// <summary>Classifies opaque, caller-supplied topology claims without inspecting IIS or filesystem paths.</summary>
public static class IisVirtualDirectoryCoverage
{
    public const int MaximumRowsPerInput = 4096;

    /// <summary>
    /// Counts distinct directories. A unique complete chain is Linked. Conflicting known edges
    /// take precedence as Ambiguous; missing claims, unknown membership or malformed claims
    /// for the same key cannot establish a link. Exact repeats do not create a conflict.
    /// </summary>
    public static IisVirtualDirectoryCounts Summarize(
        IReadOnlyList<IisVirtualDirectoryClaim> directories,
        IReadOnlyList<IisApplicationPlacement> applications,
        IReadOnlyList<Guid> sites,
        IReadOnlyList<Guid> pools)
    {
        ArgumentNullException.ThrowIfNull(directories);
        ArgumentNullException.ThrowIfNull(applications);
        ArgumentNullException.ThrowIfNull(sites);
        ArgumentNullException.ThrowIfNull(pools);
        if (directories.Count > MaximumRowsPerInput || applications.Count > MaximumRowsPerInput ||
            sites.Count > MaximumRowsPerInput || pools.Count > MaximumRowsPerInput)
            return new(0, 0, 0, 0, true);

        var siteKeys = sites.Where(key => key != Guid.Empty).ToHashSet();
        var poolKeys = pools.Where(key => key != Guid.Empty).ToHashSet();
        int invalid = sites.Count(key => key == Guid.Empty) + pools.Count(key => key == Guid.Empty) +
            directories.Count(row => row is null || row.DirectoryKey == Guid.Empty || row.ApplicationKey == Guid.Empty) +
            applications.Count(row => row is null || row.ApplicationKey == Guid.Empty ||
                row.SiteKey == Guid.Empty || row.PoolKey == Guid.Empty);

        var placements = applications.Where(row => row is not null && row.ApplicationKey != Guid.Empty)
            .GroupBy(row => row.ApplicationKey)
            .ToDictionary(group => group.Key, group => (
                Site: Resolve(group.Select(row => row.SiteKey)), Pool: Resolve(group.Select(row => row.PoolKey))));
        int linked = 0, incomplete = 0, ambiguous = 0;
        foreach (var group in directories.Where(row => row is not null && row.DirectoryKey != Guid.Empty)
                     .GroupBy(row => row.DirectoryKey))
        {
            var owner = Resolve(group.Select(row => row.ApplicationKey));
            var found = placements.TryGetValue(owner.Key, out var placement);
            if (owner.Conflicting || (found && (placement.Site.Conflicting || placement.Pool.Conflicting)))
                ambiguous++;
            else if (!owner.Complete || !found || !placement.Site.Complete || !placement.Pool.Complete ||
                     !siteKeys.Contains(placement.Site.Key) || !poolKeys.Contains(placement.Pool.Key))
                incomplete++;
            else
                linked++;
        }
        return new(linked, incomplete, ambiguous, invalid, false);
    }

    private static (Guid Key, bool Complete, bool Conflicting) Resolve(IEnumerable<Guid?> claims)
    {
        Guid key = Guid.Empty;
        bool incomplete = false;
        foreach (Guid? claim in claims)
        {
            if (claim is null || claim == Guid.Empty)
                incomplete = true;
            else if (key == Guid.Empty)
                key = claim.Value;
            else if (key != claim)
                return (Guid.Empty, false, true);
        }
        return (key, !incomplete && key != Guid.Empty, false);
    }
}
