using EMI.Domain;

namespace EMI.Application.Analysis;

public enum DependencyEvidenceFamily { Database, Package, Certificate, Diagnostic }

public readonly record struct DependencyReference(Guid Scope, Guid Component, Guid Key,
    DependencyEvidenceFamily Family, Guid Evidence, DateTimeOffset WindowStart, DateTimeOffset WindowEnd);
public readonly record struct DependencyEvidenceCandidate(Guid Scope, Guid Key, Guid Target,
    DependencyEvidenceFamily Family, Guid Evidence, DateTimeOffset ObservedAt);

/// <summary>Joins one approved normalized snapshot by synthetic reference keys, never by raw endpoint, path or log values.</summary>
public static class TypedDependencyRelationshipReport
{
    private const int MaximumReferences = 128;
    private const int MaximumCandidates = 512;
    private const int MaximumEvidenceIds = 16;

    public static Collection Project(Guid approvedScope, IReadOnlyList<DependencyReference> references,
        IReadOnlyList<DependencyEvidenceCandidate> candidates, DateTimeOffset assessedAt)
    {
        ArgumentNullException.ThrowIfNull(references);
        ArgumentNullException.ThrowIfNull(candidates);
        if (assessedAt == default)
            throw new ArgumentOutOfRangeException(nameof(assessedAt));

        const string guidance = "Typed reference correlations only; not live connectivity, trust validation or causality.";
        if (approvedScope == Guid.Empty)
            return new(RunStatus.Skipped, guidance, [], "DependencyScopeNotApproved");
        if (references.Count > MaximumReferences || candidates.Count > MaximumCandidates)
            return new(RunStatus.Partial, guidance, [], "DependencyRelationshipLimitExceeded");

        var ordered = new Dictionary<(Guid Component, Guid Key, DependencyEvidenceFamily Family), DependencyReference>();
        foreach (var claim in references)
        {
            if (claim.Scope != approvedScope || claim.Component == Guid.Empty || claim.Key == Guid.Empty ||
                claim.Evidence == Guid.Empty || !Enum.IsDefined(claim.Family) || claim.WindowStart == default ||
                claim.WindowEnd < claim.WindowStart || claim.WindowEnd > assessedAt ||
                !ordered.TryAdd((claim.Component, claim.Key, claim.Family), claim))
                return new(RunStatus.Skipped, guidance, [], "InvalidDependencyReference");
        }
        if (ordered.Count == 0)
            return new(RunStatus.Skipped, guidance, []);

        var scopedCandidates = candidates.Where(candidate => candidate.Scope == approvedScope).ToArray();
        var eligible = scopedCandidates.Where(candidate => candidate.Key != Guid.Empty &&
            candidate.Target != Guid.Empty && candidate.Evidence != Guid.Empty && Enum.IsDefined(candidate.Family) &&
            candidate.ObservedAt != default && candidate.ObservedAt <= assessedAt).ToArray();
        var normalized = eligible.Distinct().ToLookup(candidate => (candidate.Key, candidate.Family));

        var rows = new List<Observation>();
        var at = assessedAt.ToUniversalTime();
        int invalid = scopedCandidates.Length - eligible.Length;
        bool complete = invalid == 0;
        rows.Add(new("dependency.relationships", "invalidScopedCandidateCount", invalid,
            "Normalized dependency evidence coverage", at, "count", EvidenceType: "Inferred",
            Classification: DataClassification.Restricted));
        foreach (var item in ordered.Values.OrderBy(item => item.Component).ThenBy(item => item.Family).ThenBy(item => item.Key))
        {
            var candidatesInWindow = normalized[(item.Key, item.Family)]
                .Where(candidate => candidate.ObservedAt >= item.WindowStart && candidate.ObservedAt <= item.WindowEnd &&
                    candidate.Target != item.Component && candidate.Evidence != item.Evidence).ToArray();
            var targets = candidatesInWindow.Select(candidate => candidate.Target).Distinct().Take(2).ToArray();
            string entity = $"dependency.relationship.{item.Component:N}.{item.Family}.{item.Key:N}";
            string source = item.Family switch
            {
                DependencyEvidenceFamily.Database => "Normalized database configuration evidence",
                DependencyEvidenceFamily.Package => "Normalized package declaration evidence",
                DependencyEvidenceFamily.Certificate => "Normalized public certificate association evidence",
                _ => "Normalized diagnostic window evidence"
            };
            var kind = item.Family switch
            {
                DependencyEvidenceFamily.Database => RelationshipKind.UsesConfigured,
                DependencyEvidenceFamily.Package => RelationshipKind.DependsOnPackage,
                DependencyEvidenceFamily.Certificate => RelationshipKind.HasCertificate,
                _ => RelationshipKind.RelatedEvent
            };
            var targetEvidence = targets.Length == 1
                ? candidatesInWindow.Select(candidate => candidate.Evidence).Distinct().Order().ToArray()
                : Array.Empty<Guid>();
            string state = targets.Length switch { 0 => "Unresolved", 1 => "Correlated", _ => "Ambiguous" };
            bool capped = targetEvidence.Length > MaximumEvidenceIds;
            complete &= state == "Correlated" && !capped;
            string confidence = item.Family == DependencyEvidenceFamily.Diagnostic || state != "Correlated" || capped
                ? "Low" : "High";

            Add("relationKind", kind.ToString());
            Add("relationState", state);
            Add("referenceEvidence", item.Evidence.ToString("N"));
            Add("windowStartUtc", item.WindowStart.ToUniversalTime());
            Add("windowEndUtc", item.WindowEnd.ToUniversalTime());
            Add("targetReference", targets.Length == 1 ? targets[0].ToString("N") : null);
            Add("targetEvidenceCount", targets.Length == 1 ? targetEvidence.Length : null,
                capped ? "Truncated" : null);
            int exported = Math.Min(MaximumEvidenceIds, targetEvidence.Length);
            for (int i = 0; i < exported; i++)
                Add("targetEvidence." + (i + 1).ToString("D2", System.Globalization.CultureInfo.InvariantCulture),
                    targetEvidence[i].ToString("N"));
            void Add(string field, object? value, string? status = null) =>
                rows.Add(new(entity, field, value, source, at, ValueStatus: status ?? (value is null ? "Unresolved" : "Present"),
                    EvidenceType: "Inferred", Confidence: confidence, Classification: DataClassification.Restricted));
        }

        return new(complete ? RunStatus.Success : RunStatus.Partial, guidance, rows.AsReadOnly());
    }
}
