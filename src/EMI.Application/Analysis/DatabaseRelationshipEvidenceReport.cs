using EMI.Domain;

namespace EMI.Application.Analysis;

public readonly record struct ScopedDatabaseEvidenceCandidate(DependencyEvidenceCandidate Reference,
    DatabaseProviderFamily Provider, ConnectionMetadataCoverage Coverage);

/// <summary>Correlates a provider-consistent passive declaration to one approved normalized snapshot.</summary>
public static class DatabaseRelationshipEvidenceReport
{
    private const int MaximumCandidates = 64;

    public static Collection Project(Guid approvedScope, DependencyReference reference, string? approvedProvider,
        ConnectionMetadataCoverage coverage, IReadOnlyList<string?> redactedFields,
        IReadOnlyList<ScopedDatabaseEvidenceCandidate> candidates, DateTimeOffset evidenceAt)
    {
        ArgumentNullException.ThrowIfNull(redactedFields);
        ArgumentNullException.ThrowIfNull(candidates);
        if (evidenceAt == default)
            throw new ArgumentOutOfRangeException(nameof(evidenceAt));

        const string guidance = "Passive database evidence only; no connection or data access was performed.";
        if (approvedScope == Guid.Empty || reference.Scope != approvedScope || reference.Family != DependencyEvidenceFamily.Database)
            return new(RunStatus.Skipped, guidance, [], "DatabaseRelationshipNotApproved");
        if (candidates.Count > MaximumCandidates)
            return new(RunStatus.Partial, guidance, [], "DatabaseRelationshipLimitExceeded");

        var normalized = ConnectionMetadataShape.NormalizeRedactedFields(approvedProvider, coverage, redactedFields);
        var at = evidenceAt.ToUniversalTime();
        const string entity = "database.relationshipEvidence";
        var rows = new List<Observation> { Field("databaseCoverage", normalized.Status.ToString()) };
        if (normalized is not { Status: RedactedConnectionMetadataStatus.Observed, Profile.Provider: var provider })
            return new(RunStatus.Partial, guidance, rows.AsReadOnly());

        rows.Add(Field("providerFamily", provider.ToString()));
        foreach (var kind in normalized.Profile.ObservedKinds)
            rows.Add(Field("present." + kind, true));

        var admitted = candidates.Where(candidate => candidate.Reference.Scope == approvedScope &&
            candidate.Reference.Key == reference.Key && candidate.Reference.Family == DependencyEvidenceFamily.Database &&
            candidate.Provider == provider && candidate.Coverage == ConnectionMetadataCoverage.Observed)
            .Select(candidate => candidate.Reference).ToArray();
        var relations = TypedDependencyRelationshipReport.Project(approvedScope, [reference], admitted, at);
        rows.AddRange(relations.Observations);
        return new(relations.Status, guidance, rows.AsReadOnly(), relations.ErrorCode);

        Observation Field(string field, object value) =>
            new(entity, field, value, "Scoped passive database evidence", at, EvidenceType: "Inferred",
                Classification: DataClassification.Restricted);
    }
}
