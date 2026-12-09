namespace EMI.Application.Analysis;

/// <summary>A relationship reported by an authorized upstream producer, not inferred from the package key.</summary>
public enum PackageDependencyRelationship { Unknown = 0, Direct = 1, Transitive = 2 }

/// <summary>
/// The opaque key is assigned by the caller consistently for a canonical package ID and
/// version within one evidence corpus. A null key means that the package identity is unavailable.
/// </summary>
public sealed record PackageDependencyEvidence(Guid? CanonicalPackageKey, PackageDependencyRelationship Relationship);

public readonly record struct PackageCoverageCounts(
    int Direct,
    int Transitive,
    int Both,
    int Unknown,
    int MissingIdentityRows,
    int UnknownRelationshipRows,
    int InvalidRows,
    bool LimitExceeded)
{
    public int UniquePackages => Direct + Transitive + Both + Unknown;
}

public static class PackageEvidenceCoverage
{
    public const int MaximumEvidenceRows = 4096;

    /// <summary>
    /// Groups only caller-normalized identities and reports disjoint relationship counts.
    /// Unknown observations are counted separately and cannot erase known relationship evidence.
    /// Invalid or unidentified rows do not create package identities. Over-limit input produces
    /// no partial results. The output contains no identifiers, versions, or package contents.
    /// </summary>
    public static PackageCoverageCounts Summarize(IReadOnlyList<PackageDependencyEvidence?> evidence)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        if (evidence.Count > MaximumEvidenceRows)
            return new(0, 0, 0, 0, 0, 0, 0, LimitExceeded: true);

        var relationships = new Dictionary<Guid, int>();
        int missingIdentity = 0, unknownRelationship = 0, invalid = 0;
        foreach (var row in evidence)
        {
            if (row is null || row.CanonicalPackageKey == Guid.Empty || !Enum.IsDefined(row.Relationship))
            {
                invalid++;
                continue;
            }

            if (row.Relationship == PackageDependencyRelationship.Unknown)
                unknownRelationship++;
            if (row.CanonicalPackageKey is not { } key)
            {
                missingIdentity++;
                continue;
            }

            relationships[key] = relationships.GetValueOrDefault(key) | (int)row.Relationship;
        }

        int direct = 0, transitive = 0, both = 0, unknown = 0;
        foreach (int relationship in relationships.Values)
        {
            switch (relationship)
            {
                case (int)PackageDependencyRelationship.Direct: direct++; break;
                case (int)PackageDependencyRelationship.Transitive: transitive++; break;
                case (int)PackageDependencyRelationship.Direct | (int)PackageDependencyRelationship.Transitive:
                    both++;
                    break;
                default: unknown++; break;
            }
        }

        return new(direct, transitive, both, unknown, missingIdentity, unknownRelationship, invalid, LimitExceeded: false);
    }
}
