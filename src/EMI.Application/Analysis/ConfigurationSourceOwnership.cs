using EMI.Domain;

namespace EMI.Application.Analysis;

/// <summary>Caller-normalized configuration source and owner tokens; no paths, keys or values.</summary>
public readonly record struct ConfigurationSourceClaim(Guid RootKey, Guid SourceKey, Guid? OwnerKey);

public readonly record struct ConfigurationSourceOwnershipCounts(
    int ApprovedRoots, int ObservedSources, int Owned, int Unresolved, int Ambiguous,
    int OutOfScopeRows, int InvalidRows, bool InvalidApproval = false, bool LimitExceeded = false);

public enum ConfigurationSourceFamily { DotNet, Node, Java, Python, Php, Generic, Hosting }

public readonly record struct TypedConfigurationSourceClaim(
    ConfigurationSourceClaim Source, ConfigurationSourceFamily Family);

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

    /// <summary>Reports typed source ownership from supplied scoped claims; it never discovers roots or opens sources.</summary>
    public static Collection Project(IReadOnlyList<Guid> approvedRoots,
        IReadOnlyList<TypedConfigurationSourceClaim> claims, DateTimeOffset evidenceAt)
    {
        ArgumentNullException.ThrowIfNull(approvedRoots);
        ArgumentNullException.ThrowIfNull(claims);
        if (evidenceAt == default)
            throw new ArgumentOutOfRangeException(nameof(evidenceAt));
        const string guidance = "Typed claims from approved roots only; no source files were opened.";
        if (approvedRoots.Count > MaximumRoots || claims.Count > MaximumClaims)
            return new(RunStatus.Partial, guidance, [], "ConfigurationOwnershipLimitExceeded");
        if (approvedRoots.Contains(Guid.Empty))
            return new(RunStatus.Skipped, guidance, [], "InvalidConfigurationOwnershipScope");
        if (approvedRoots.Count == 0)
            return new(RunStatus.Skipped, guidance, []);

        var at = evidenceAt.ToUniversalTime();
        const string source = "Scoped configuration source claims";
        var roots = approvedRoots.ToHashSet();
        var rows = new List<Observation>();
        var matters = new List<TypedConfigurationSourceClaim>();
        int rejected = 0;
        foreach (var claim in claims)
        {
            if (claim.Source is { RootKey: var root, SourceKey: var key, OwnerKey: var owner } &&
                root != Guid.Empty && roots.Contains(root) && key != Guid.Empty && owner != Guid.Empty &&
                Enum.IsDefined(claim.Family))
                matters.Add(claim);
            else
                rejected++;
        }

        bool complete = rejected == 0;
        const string summary = "configuration.ownership";
        rows.Add(Field(summary, "approvedRootCount", roots.Count, "Present", "count"));
        rows.Add(Field(summary, "excludedClaimCount", rejected, "Present", "count"));
        int rootsWithClaims = matters.Select(claim => claim.Source.RootKey).Distinct().Count();
        rows.Add(Field(summary, "rootsWithoutSourceEvidence", roots.Count - rootsWithClaims, "Present", "count"));
        complete &= rootsWithClaims == roots.Count;

        foreach (var group in matters.GroupBy(claim => (claim.Source.RootKey, claim.Source.SourceKey))
            .OrderBy(group => group.Key.RootKey).ThenBy(group => group.Key.SourceKey))
        {
            var families = group.Select(claim => claim.Family).Distinct().Take(2).ToArray();
            var owners = group.Select(claim => claim.Source.OwnerKey).OfType<Guid>().Distinct().Take(2).ToArray();
            bool ambiguous = families.Length > 1 || owners.Length > 1;
            bool owned = !ambiguous && owners.Length == 1 && group.All(claim => claim.Source.OwnerKey.HasValue);
            complete &= owned;
            string entity = $"configuration.ownership/{group.Key.RootKey:N}/{group.Key.SourceKey:N}";
            rows.Add(Field(entity, "sourceFamily", families.Length == 1 ? families[0].ToString() : null,
                families.Length == 1 ? "Present" : "Unresolved"));
            rows.Add(Field(entity, "ownershipState", owned ? "Owned" : ambiguous ? "Ambiguous" : "Unresolved", "Present"));
            rows.Add(Field(entity, "opaqueOwnerReference", owned ? owners[0].ToString("N") : null,
                owned ? "Present" : "Unresolved"));
        }

        return new(complete ? RunStatus.Success : RunStatus.Partial, guidance, rows.AsReadOnly());

        Observation Field(string entity, string field, object? value, string status, string? unit = null) =>
            new(entity, field, value, source, at, unit, status, "Inferred", Classification: DataClassification.Restricted);
    }

}
