namespace EMI.Application.Analysis;

/// <summary>A caller-normalized package/version key and an independent provenance key.</summary>
public sealed record PackageRelationshipEvidence(
    Guid? CanonicalPackageKey, Guid? ProvenanceKey, PackageDependencyRelationship Relationship);

public readonly record struct PackageConsistencyCounts(
    int SingleRoleGroups, int ConflictingGroups, int UnknownGroups, int CrossSourceMixedPackages,
    int MissingIdentityRows, int MissingProvenanceRows, int UnknownRelationshipRows, int MalformedRows,
    bool LimitExceeded);

public static class PackageEvidenceConsistency
{
    private const int Direct = 1;
    private const int Transitive = 2;

    /// <summary>
    /// Checks relationship consistency by the exact package/version and provenance pair. Only opposing
    /// known roles in a single pair conflict; independent single-role sources can legitimately differ.
    /// Row counters may overlap. Unknown rows cannot erase a known role, and over-limit input yields
    /// no partial results. The output retains neither keys nor evidence contents.
    /// </summary>
    public static PackageConsistencyCounts Summarize(IReadOnlyList<PackageRelationshipEvidence?> evidence)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        if (evidence.Count > PackageEvidenceCoverage.MaximumEvidenceRows)
            return new(0, 0, 0, 0, 0, 0, 0, 0, LimitExceeded: true);

        var groups = new Dictionary<(Guid Package, Guid Provenance), int>();
        int missingIdentity = 0, missingProvenance = 0, unknownRows = 0, malformed = 0;
        foreach (var row in evidence)
        {
            if (row is null || row.CanonicalPackageKey == Guid.Empty || row.ProvenanceKey == Guid.Empty
                || !Enum.IsDefined(row.Relationship))
            {
                malformed++;
                continue;
            }

            if (row.Relationship == PackageDependencyRelationship.Unknown)
                unknownRows++;
            if (!row.CanonicalPackageKey.HasValue)
                missingIdentity++;
            if (!row.ProvenanceKey.HasValue)
                missingProvenance++;
            if (row.CanonicalPackageKey is not { } package || row.ProvenanceKey is not { } provenance)
                continue;

            int role = row.Relationship switch
            {
                PackageDependencyRelationship.Direct => Direct,
                PackageDependencyRelationship.Transitive => Transitive,
                _ => 0
            };
            var key = (package, provenance);
            groups[key] = groups.GetValueOrDefault(key) | role;
        }

        var independentRoles = new Dictionary<Guid, int>();
        int single = 0, conflicting = 0, unknown = 0;
        foreach (var (key, roles) in groups)
        {
            switch (roles)
            {
                case Direct or Transitive:
                    single++;
                    independentRoles[key.Package] = independentRoles.GetValueOrDefault(key.Package) | roles;
                    break;
                case Direct | Transitive:
                    conflicting++;
                    break;
                default:
                    unknown++;
                    break;
            }
        }

        int mixed = independentRoles.Values.Count(roles => roles == (Direct | Transitive));
        return new(single, conflicting, unknown, mixed, missingIdentity, missingProvenance, unknownRows, malformed,
            LimitExceeded: false);
    }
}
