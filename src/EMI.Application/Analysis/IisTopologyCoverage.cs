namespace EMI.Application.Analysis;

/// <summary>A supplied site-to-pool claim; a null endpoint means that its identity is missing.</summary>
public sealed record IisSitePoolEvidence(Guid? SiteKey, Guid? PoolKey);

public readonly record struct IisTopologyCounts(
    int Sites,
    int Pools,
    int LinkedClaims,
    int DanglingClaims,
    int MissingEndpointRows,
    int DuplicateClaims,
    int DuplicateMembershipRows,
    int InvalidRows,
    int SitesWithoutVerifiedLink,
    bool LimitExceeded);

public static class IisTopologyCoverage
{
    public const int MaximumSites = 1024;
    public const int MaximumPools = 1024;
    public const int MaximumClaims = 4096;

    /// <summary>
    /// Summarizes one caller-supplied topology scope. Fully stated claims are deduplicated and
    /// linked only when both endpoint keys occur in their respective membership sets.
    /// Dangling means absent from the supplied membership, not absent from IIS. No identities
    /// or configuration details are returned. This operates on evidence only and does not query IIS.
    /// </summary>
    public static IisTopologyCounts Summarize(
        IReadOnlyList<Guid> siteKeys,
        IReadOnlyList<Guid> poolKeys,
        IReadOnlyList<IisSitePoolEvidence?> claims)
    {
        ArgumentNullException.ThrowIfNull(siteKeys);
        ArgumentNullException.ThrowIfNull(poolKeys);
        ArgumentNullException.ThrowIfNull(claims);
        if (siteKeys.Count > MaximumSites || poolKeys.Count > MaximumPools || claims.Count > MaximumClaims)
            return new(0, 0, 0, 0, 0, 0, 0, 0, 0, LimitExceeded: true);

        int invalid = 0, duplicateMembership = 0;
        var sites = Index(siteKeys, ref invalid, ref duplicateMembership);
        var pools = Index(poolKeys, ref invalid, ref duplicateMembership);
        var edges = new HashSet<(Guid Site, Guid Pool)>();
        var linkedSites = new HashSet<Guid>();

        int linked = 0, dangling = 0, missing = 0, duplicateClaims = 0;
        foreach (var claim in claims)
        {
            if (claim is null || claim.SiteKey == Guid.Empty || claim.PoolKey == Guid.Empty)
            {
                invalid++;
                continue;
            }

            if (claim.SiteKey is not { } site || claim.PoolKey is not { } pool)
            {
                missing++;
                continue;
            }

            if (!edges.Add((site, pool)))
                duplicateClaims++;
            else if (!sites.Contains(site) || !pools.Contains(pool))
                dangling++;
            else
            {
                linked++;
                linkedSites.Add(site);
            }
        }

        return new(sites.Count, pools.Count, linked, dangling, missing, duplicateClaims,
            duplicateMembership, invalid, sites.Count - linkedSites.Count, LimitExceeded: false);
    }

    private static HashSet<Guid> Index(IReadOnlyList<Guid> keys, ref int invalid, ref int duplicate)
    {
        var index = new HashSet<Guid>();
        foreach (Guid key in keys)
        {
            if (key == Guid.Empty)
                invalid++;
            else if (!index.Add(key))
                duplicate++;
        }

        return index;
    }
}
