using EMI.Domain;

namespace EMI.Application.Analysis;

public enum IisFolderRelation { ApplicationRoot, SeparatelyApprovedNeighbor }
public enum IisFolderEvidenceCoverage { Observed, AccessDenied, Unsupported, NotCollected }

[Flags]
public enum IisFolderIndicators
{
    None = 0, Deployment = 1, Backup = 2, Log = 4, Json = 8, XmlConfiguration = 16, Text = 32,
    DeclaredConnection = 64, DeclaredServerReference = 128, PlaintextCredentialReported = 256,
    DebugLoggingReported = 512
}

public readonly record struct ApprovedIisFolderContext(Guid Folder, IisFolderRelation Relation);
public readonly record struct SuppliedIisFolderContextClaim(Guid Folder, DateTimeOffset CapturedAt,
    IisFolderEvidenceCoverage Coverage, IisFolderIndicators Indicators = IisFolderIndicators.None);
public sealed record SuppliedIisFolderContextSnapshot(Guid Scope, Guid Snapshot, Guid ServerReference,
    IReadOnlyList<SuppliedIisFolderContextClaim> Claims);

/// <summary>Evaluates normalized metadata from already approved folders. No names, values, drive walks or content readers.</summary>
internal static class ApprovedIisFolderContextReport
{
    private const int MaximumFolders = 32;
    private const int MaximumClaims = 128;
    private const IisFolderIndicators All = IisFolderIndicators.Deployment | IisFolderIndicators.Backup |
        IisFolderIndicators.Log | IisFolderIndicators.Json | IisFolderIndicators.XmlConfiguration |
        IisFolderIndicators.Text | IisFolderIndicators.DeclaredConnection | IisFolderIndicators.DeclaredServerReference |
        IisFolderIndicators.PlaintextCredentialReported | IisFolderIndicators.DebugLoggingReported;

    internal static IReadOnlyList<ApprovedIisFolderContext>? Freeze(IReadOnlyList<ApprovedIisFolderContext>? approved)
    {
        if (approved is not { Count: > 0 and <= MaximumFolders })
            return null;
        var copy = approved.Take(MaximumFolders + 1).ToArray();
        if (copy.Length != approved.Count || copy.Any(x => x.Folder == Guid.Empty || !Enum.IsDefined(x.Relation)) ||
            copy.Select(x => x.Folder).Distinct().Count() != copy.Length)
            return null;
        return Array.AsReadOnly(copy);
    }

    internal static Collection Project(IisConfigurationCollectionScope scope, IReadOnlyList<ApprovedIisFolderContext>? approved,
        SuppliedIisFolderContextSnapshot? supplied, DateTimeOffset asOf, CancellationToken token)
    {
        const string prefix = "iis.approvedFolderContext";
        const string summary = "Supplied IIS folder indicators only; no file content or broad scan, and no security verdict.";
        var rows = new List<Observation>();
        if (approved is null) return Partial("ScopeNotApproved");
        if (supplied is null) return Partial("NotCollected");
        if (supplied.Scope != scope.Scope || supplied.Snapshot != scope.Snapshot || supplied.ServerReference != scope.ServerReference)
            return Partial("ScopeMismatch");
        if (supplied.Claims is null || supplied.Claims.Count > MaximumClaims)
            return Partial("OutsideSourceBudget");
        var claims = supplied.Claims.Take(MaximumClaims + 1).ToArray();
        if (claims.Length > MaximumClaims) return Partial("OutsideSourceBudget");

        var accepted = new List<SuppliedIisFolderContextClaim>();
        var allowed = approved.Select(x => x.Folder).ToHashSet();
        int excluded = 0;
        foreach (var claim in claims)
        {
            token.ThrowIfCancellationRequested();
            if (!allowed.Contains(claim.Folder) || claim.CapturedAt == default ||
                claim.CapturedAt < scope.StartsAt || claim.CapturedAt > asOf || !Enum.IsDefined(claim.Coverage) ||
                (claim.Indicators & ~All) != IisFolderIndicators.None ||
                (claim.Coverage != IisFolderEvidenceCoverage.Observed && claim.Indicators != IisFolderIndicators.None))
            {
                excluded++;
                continue;
            }
            accepted.Add(claim);
        }

        Add(prefix, "folderContextCoverage", excluded > 0 ? "PartialEvidence" : "Supplied");
        Add(prefix, "excludedFolderClaimCount", excluded, unit: "count");
        int ordinal = 0;
        foreach (var folder in approved)
        {
            token.ThrowIfCancellationRequested();
            string entity = FormattableString.Invariant($"{prefix}.{++ordinal}");
            Add(entity, "folderRelation", folder.Relation.ToString());
            var evidence = accepted.Where(x => x.Folder == folder.Folder).Select(x => (x.Coverage, x.Indicators))
                .Distinct().Take(2).ToArray();
            if (evidence.Length != 1 || evidence[0].Coverage != IisFolderEvidenceCoverage.Observed)
            {
                Add(entity, "evidenceCoverage", evidence.Length == 0 ? "NotCollected" : evidence.Length > 1 ?
                    "ConflictingEvidence" : evidence[0].Coverage.ToString());
                Add(entity, "securityAssessment", "NotAssessed");
                continue;
            }

            var flags = evidence[0].Indicators;
            Add(entity, "evidenceCoverage", "Observed");
            var purposes = flags & (IisFolderIndicators.Deployment | IisFolderIndicators.Backup | IisFolderIndicators.Log);
            Add(entity, "inferredFolderPurpose", purposes switch
            {
                IisFolderIndicators.Deployment => "DeploymentCandidate",
                IisFolderIndicators.Backup => "BackupCandidate",
                IisFolderIndicators.Log => "LogCandidate",
                IisFolderIndicators.None => "Unknown",
                _ => "MixedIndicators"
            });
            foreach (var flag in Enum.GetValues<IisFolderIndicators>().Where(x => x != IisFolderIndicators.None && flags.HasFlag(x)))
                Add(entity, "indicator" + flag, true);

            if (folder.Relation == IisFolderRelation.ApplicationRoot && flags.HasFlag(IisFolderIndicators.Backup))
                Add(entity, "securityFindingBackupInAppRoot", "Verify web exposure and move backups outside the application root.");
            if (flags.HasFlag(IisFolderIndicators.PlaintextCredentialReported))
                Add(entity, "securityFindingCredentialHandling", "Review the supplied plaintext classification; use a secret reference.");
            if (flags.HasFlag(IisFolderIndicators.DebugLoggingReported))
                Add(entity, "developmentFindingDebugLogging", "Review production log levels and debug settings.");
            if (purposes is not (IisFolderIndicators.None or IisFolderIndicators.Deployment or IisFolderIndicators.Backup or IisFolderIndicators.Log))
                Add(entity, "developmentFindingMixedPurpose", "Review separation of deployment, backups and logs.");
            Add(entity, "securityAssessment", "IndicatorsOnlyNotASecurityVerdict");
        }
        return new(RunStatus.Partial, summary, rows.AsReadOnly());

        Collection Partial(string coverage)
        {
            Add(prefix, "folderContextCoverage", coverage);
            return new(RunStatus.Partial, summary, rows.AsReadOnly());
        }

        void Add(string entity, string field, object value, string? unit = null) =>
            rows.Add(new(entity, field, value, "Scoped supplied folder classifications", asOf.ToUniversalTime(),
                Unit: unit, EvidenceType: "Inferred", Classification: DataClassification.Restricted));
    }
}
