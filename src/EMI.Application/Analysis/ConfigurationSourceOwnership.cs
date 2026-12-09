namespace EMI.Application.Analysis;

/// <summary>Caller-normalized configuration source and owner tokens; no paths, keys or values.</summary>
public readonly record struct ConfigurationSourceClaim(Guid RootKey, Guid SourceKey, Guid? OwnerKey);

public readonly record struct ConfigurationSourceOwnershipCounts(
    int ApprovedRoots, int ObservedSources, int Owned, int Unresolved, int Ambiguous,
    int OutOfScopeRows, int InvalidRows, bool InvalidApproval = false, bool LimitExceeded = false);

public static class ConfigurationSourceOwnership
{
    public const int MaximumRoots = 1024;
    public const int MaximumClaims = 4096;

    /// <summary>
    /// Summarizes evidence per approved (root, source) pair. One or more identical known owners
    /// establish a supplied claim only if no missing claim remains. Differing owners are ambiguous.
    /// No assumption is made about files or configuration values in the root.
    /// </summary>
    public static ConfigurationSourceOwnershipCounts Summarize(
        IReadOnlyList<Guid> approvedRoots, IReadOnlyList<ConfigurationSourceClaim> claims)
    {
        ArgumentNullException.ThrowIfNull(approvedRoots);
        ArgumentNullException.ThrowIfNull(claims);
        if (approvedRoots.Count > MaximumRoots || claims.Count > MaximumClaims)
            return default(ConfigurationSourceOwnershipCounts) with { LimitExceeded = true };
        if (approvedRoots.Contains(Guid.Empty))
            return default(ConfigurationSourceOwnershipCounts) with { InvalidApproval = true };

        var roots = approvedRoots.ToHashSet();
        var accepted = new List<ConfigurationSourceClaim>();
        int outside = 0, invalid = 0;
        foreach (var claim in claims)
        {
            if (claim.RootKey == Guid.Empty || claim.SourceKey == Guid.Empty || claim.OwnerKey == Guid.Empty)
                invalid++;
            else if (!roots.Contains(claim.RootKey))
                outside++;
            else
                accepted.Add(claim);
        }

        int owned = 0, unresolved = 0, ambiguous = 0;
        foreach (var group in accepted.GroupBy(claim => (claim.RootKey, claim.SourceKey)))
        {
            var owners = group.Where(claim => claim.OwnerKey.HasValue)
                .Select(claim => claim.OwnerKey).Distinct().Take(2).ToArray();
            if (owners.Length > 1)
                ambiguous++;
            else if (owners.Length == 0 || group.Any(claim => !claim.OwnerKey.HasValue))
                unresolved++;
            else
                owned++;
        }
        return new(roots.Count, owned + unresolved + ambiguous, owned, unresolved, ambiguous, outside, invalid);
    }
}
