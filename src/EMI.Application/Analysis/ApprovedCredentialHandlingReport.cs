using EMI.Domain;

namespace EMI.Application.Analysis;

public enum CredentialFieldCategory { ConnectionString, UserName, Password }
public enum CredentialStorageCategory { Unknown, Hash, Plaintext, Encrypted, SecretReference, NoInlineCredential }
public enum CredentialEvidenceBasis { Unknown, FormatOnly, ApprovedSourceDeclaration, ReviewedStorageContract }

/// <summary>Normalized handling evidence only. This contract accepts no name, content, credential, or hash value.</summary>
public readonly record struct SuppliedCredentialHandlingClaim(Guid Root, Guid Source, CredentialFieldCategory Field,
    CredentialStorageCategory Storage, CredentialEvidenceBasis Basis, DateTimeOffset CapturedAt);

internal static class ApprovedCredentialHandlingReport
{
    internal const int MaximumClaims = 256;

    internal static IReadOnlyList<Observation> Project(ApprovedConfigurationOwnershipScope scope,
        IReadOnlyList<TypedConfigurationSourceClaim> knownSources, DateTimeOffset asOf,
        IReadOnlyList<SuppliedCredentialHandlingClaim>? supplied, CancellationToken token)
    {
        const string entity = "configuration.credentialHandling";
        const string provenance = "Approved supplied handling classifications; no raw values or file access";
        var rows = new List<Observation>();
        if (supplied is null)
        {
            Add(entity, "evidenceCoverage", "NotCollected");
            return rows.AsReadOnly();
        }

        var snapshot = supplied.Count > MaximumClaims ? null : supplied.Take(MaximumClaims + 1).ToArray();
        if (snapshot is null || snapshot.Length > MaximumClaims)
        {
            Add(entity, "evidenceCoverage", "OutsideSourceBudget");
            return rows.AsReadOnly();
        }

        var roots = scope.ApprovedRoots.ToHashSet();
        var sources = knownSources.Where(claim => roots.Contains(claim.Source.RootKey) &&
            claim.Source.SourceKey != Guid.Empty && claim.Source.OwnerKey != Guid.Empty && Enum.IsDefined(claim.Family))
            .Select(claim => (claim.Source.RootKey, claim.Source.SourceKey)).ToHashSet();
        var accepted = new List<SuppliedCredentialHandlingClaim>();
        int rejected = 0;
        foreach (var claim in snapshot)
        {
            token.ThrowIfCancellationRequested();
            if (!sources.Contains((claim.Root, claim.Source)) || !Enum.IsDefined(claim.Field) ||
                !Enum.IsDefined(claim.Storage) || !Enum.IsDefined(claim.Basis) ||
                claim.CapturedAt < scope.StartsAt || claim.CapturedAt > asOf)
            {
                rejected++;
                continue;
            }
            accepted.Add(claim);
        }

        var counts = new Dictionary<(CredentialFieldCategory Field, string Handling), int>();
        foreach (var group in accepted.GroupBy(row => (row.Root, row.Source, row.Field)))
        {
            token.ThrowIfCancellationRequested();
            var normalized = group.Select(Interpret).Distinct(StringComparer.Ordinal).Take(2).ToArray();
            string handling = normalized.Length == 1 ? normalized[0] : "ConflictingEvidence";
            var key = (group.Key.Field, handling);
            counts[key] = counts.GetValueOrDefault(key) + 1;
        }

        Add(entity, "evidenceCoverage", rejected > 0 ? "PartialEvidence" :
            snapshot.Length == 0 ? "NoClassificationSupplied" : "SuppliedClassifications");
        Add(entity, "rejectedClaimCount", rejected, "count");
        foreach (var (key, count) in counts.OrderBy(pair => pair.Key.Field).ThenBy(pair => pair.Key.Handling, StringComparer.Ordinal))
            Add(entity + "." + key.Field, key.Handling + "Count", count, "count");
        return rows.AsReadOnly();

        void Add(string group, string field, object value, string? unit = null) =>
            rows.Add(new(group, field, value, provenance, asOf.ToUniversalTime(), Unit: unit,
                EvidenceType: "Inferred", Classification: DataClassification.Restricted));
    }

    private static string Interpret(SuppliedCredentialHandlingClaim claim)
    {
        if (claim.Storage == CredentialStorageCategory.Hash)
            return claim.Field != CredentialFieldCategory.ConnectionString &&
                claim.Basis == CredentialEvidenceBasis.ReviewedStorageContract
                ? "HashConfirmedBySuppliedContract" : "HashNotConfirmed";

        if (claim.Basis is not (CredentialEvidenceBasis.ApprovedSourceDeclaration or CredentialEvidenceBasis.ReviewedStorageContract))
            return "Unknown";

        return claim.Storage switch
        {
            CredentialStorageCategory.Plaintext => "PlaintextReported",
            CredentialStorageCategory.Encrypted => "EncryptedReported",
            CredentialStorageCategory.SecretReference => "SecretReferenceReported",
            CredentialStorageCategory.NoInlineCredential when claim.Field == CredentialFieldCategory.ConnectionString =>
                "NoInlineCredentialReported",
            _ => "Unknown"
        };
    }
}
