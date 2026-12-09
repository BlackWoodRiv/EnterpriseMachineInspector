namespace EMI.Application.Analysis;

/// <summary>
/// Relationship kinds from Master Plan §7.1. Each kind states one claim only, so a configured
/// dependency is never reported as an observed or live connection.
/// </summary>
public enum RelationshipKind
{
    UsesConfigured,
    DependsOnPackage,
    HostedBy,
    ObservedConnectionTo,
    HasCertificate,
    WritesLogsToConfigured,
    RelatedEvent
}

/// <summary>
/// Evidence strength for a relationship claim: <c>Low</c> for a static or ambiguous hint,
/// <c>High</c> for explicit configuration or a direct observation, and <c>Verified</c> only for a
/// scoped live validation at a recorded time.
/// </summary>
public enum RelationshipConfidence { Low, High, Verified }

/// <summary>Whether the claim is certain, unresolved, or has competing candidates.</summary>
public enum RelationshipStatus { Observed, Unresolved, Ambiguous }

/// <summary>
/// One directed, typed relationship claim between two opaque evidence IDs. It carries the evidence
/// that supports it, the source, the observation window and an optional scoped validation time.
/// </summary>
public sealed record EvidenceRelationship(
    string FromId,
    string ToId,
    RelationshipKind Kind,
    RelationshipConfidence Confidence,
    RelationshipStatus Status,
    IReadOnlyList<string> EvidenceIds,
    string Source,
    DateTimeOffset FirstObservedUtc,
    DateTimeOffset LastObservedUtc,
    DateTimeOffset? ValidatedAtUtc);

/// <summary>
/// Immutable, bounded set of relationship claims. It enforces the confidence rules of Master Plan
/// §7.1, so a correlation cannot be promoted to proof of cause or ongoing activity.
/// </summary>
public sealed class EvidenceRelationshipSet
{
    public const int MaxRelationships = 1024;
    public const int MaxEvidenceIds = 16;
    public const int MaxSourceLength = 128;
    public const int MaxIdLength = 48;

    private EvidenceRelationshipSet(EvidenceRelationship[] relationships) =>
        Relationships = Array.AsReadOnly(relationships);

    /// <summary>Claims sorted by source ID, then target ID, then kind.</summary>
    public IReadOnlyList<EvidenceRelationship> Relationships { get; }

    /// <summary>
    /// Validates and snapshots the claims. Duplicate directed pairs of the same kind are rejected,
    /// because one claim per pair keeps the result deterministic; competing candidates use
    /// different targets and stay <see cref="RelationshipStatus.Ambiguous"/>.
    /// </summary>
    /// <exception cref="ArgumentException">A claim is missing, malformed, duplicated or exceeds the confidence rules.</exception>
    public static EvidenceRelationshipSet Create(IEnumerable<EvidenceRelationship> relationships)
    {
        ArgumentNullException.ThrowIfNull(relationships);

        var seen = new HashSet<(string From, string To, RelationshipKind Kind)>();
        var accepted = new List<EvidenceRelationship>();
        foreach (var relationship in relationships)
        {
            if (relationship is null)
                throw new ArgumentException("Relationships cannot contain null rows.", nameof(relationships));
            if (accepted.Count >= MaxRelationships)
                throw new ArgumentException("Relationship limit exceeded.", nameof(relationships));

            ValidateId(relationship.FromId, nameof(relationship.FromId));
            ValidateId(relationship.ToId, nameof(relationship.ToId));
            if (relationship.FromId == relationship.ToId)
                throw new ArgumentException("A relationship cannot relate an item to itself.", nameof(relationships));
            if (!Enum.IsDefined(relationship.Kind) || !Enum.IsDefined(relationship.Confidence) ||
                !Enum.IsDefined(relationship.Status))
                throw new ArgumentException("Relationship kind, confidence and status must be defined.",
                    nameof(relationships));

            ValidateEvidenceIds(relationship.EvidenceIds);
            string source = ValidateSource(relationship.Source);
            ValidateWindow(relationship);
            ValidateConfidence(relationship);

            if (!seen.Add((relationship.FromId, relationship.ToId, relationship.Kind)))
                throw new ArgumentException("A directed pair may state one claim per kind.", nameof(relationships));

            accepted.Add(relationship with { Source = source });
        }

        return new(accepted
            .OrderBy(relationship => relationship.FromId, StringComparer.Ordinal)
            .ThenBy(relationship => relationship.ToId, StringComparer.Ordinal)
            .ThenBy(relationship => relationship.Kind)
            .ToArray());
    }

    /// <summary>Returns the claims that start or end at the supplied opaque ID, in set order.</summary>
    /// <exception cref="ArgumentException">The ID is not a valid opaque identifier.</exception>
    public IReadOnlyList<EvidenceRelationship> ForNode(string nodeId)
    {
        ValidateId(nodeId, nameof(nodeId));
        return Array.AsReadOnly(Relationships
            .Where(relationship => relationship.FromId == nodeId || relationship.ToId == nodeId)
            .ToArray());
    }

    private static void ValidateConfidence(EvidenceRelationship relationship)
    {
        if (relationship.Status != RelationshipStatus.Observed && relationship.Confidence != RelationshipConfidence.Low)
            throw new ArgumentException("An unresolved or ambiguous claim cannot carry High or Verified confidence.",
                nameof(relationship));

        switch (relationship.Kind)
        {
            case RelationshipKind.RelatedEvent:
                if (relationship.Confidence != RelationshipConfidence.Low)
                    throw new ArgumentException("An event correlation stays Low confidence and cannot claim cause.",
                        nameof(relationship));
                if (relationship.ValidatedAtUtc is not null)
                    throw new ArgumentException("An event correlation cannot carry a validation time.",
                        nameof(relationship));
                return;
            case RelationshipKind.ObservedConnectionTo:
                if (relationship.Confidence == RelationshipConfidence.Verified && relationship.ValidatedAtUtc is null)
                    throw new ArgumentException("Verified confidence requires a scoped validation time.",
                        nameof(relationship));
                if (relationship.Confidence != RelationshipConfidence.Verified && relationship.ValidatedAtUtc is not null)
                    throw new ArgumentException("A scoped validation time requires Verified confidence.",
                        nameof(relationship));
                return;
            default:
                if (relationship.Confidence == RelationshipConfidence.Verified)
                    throw new ArgumentException(
                        "Only an observed connection can be Verified; configured claims stay High at most.",
                        nameof(relationship));
                if (relationship.ValidatedAtUtc is not null)
                    throw new ArgumentException("Only an observed connection can carry a validation time.",
                        nameof(relationship));
                return;
        }
    }

    private static void ValidateWindow(EvidenceRelationship relationship)
    {
        if (relationship.FirstObservedUtc == default || relationship.LastObservedUtc == default)
            throw new ArgumentException("The observation window must be stated.", nameof(relationship));
        if (relationship.FirstObservedUtc > relationship.LastObservedUtc)
            throw new ArgumentException("The first observation cannot follow the last observation.",
                nameof(relationship));
        if (relationship.ValidatedAtUtc is { } validated &&
            (validated < relationship.FirstObservedUtc || validated > relationship.LastObservedUtc))
            throw new ArgumentException("A scoped validation must fall inside the observation window.",
                nameof(relationship));
    }

    private static void ValidateEvidenceIds(IReadOnlyList<string>? evidenceIds)
    {
        if (evidenceIds is null || evidenceIds.Count is 0 or > MaxEvidenceIds)
            throw new ArgumentException($"Each claim needs one to {MaxEvidenceIds} evidence IDs.",
                nameof(evidenceIds));

        var unique = new HashSet<string>(StringComparer.Ordinal);
        foreach (var id in evidenceIds)
        {
            ValidateId(id, nameof(evidenceIds));
            if (!unique.Add(id))
                throw new ArgumentException("Evidence IDs cannot repeat in one claim.", nameof(evidenceIds));
        }
    }

    private static string ValidateSource(string? source)
    {
        string trimmed = source?.Trim() ?? string.Empty;
        if (trimmed.Length is 0 or > MaxSourceLength)
            throw new ArgumentException($"A source is required and must not exceed {MaxSourceLength} characters.",
                nameof(source));
        foreach (char character in trimmed)
        {
            if (!char.IsAsciiLetterOrDigit(character) &&
                character is not (' ' or '-' or '_' or '.' or ':' or ',' or '(' or ')' or '/' or '+'))
                throw new ArgumentException("The source contains an unsupported character.", nameof(source));
        }

        return trimmed;
    }

    private static void ValidateId(string? id, string parameter)
    {
        if (id is not { Length: > 0 and <= MaxIdLength } || !char.IsAsciiLetterOrDigit(id[0]) ||
            !id.All(character => char.IsAsciiLetterOrDigit(character) || character is '-' or '_'))
            throw new ArgumentException("IDs must use bounded opaque identifier syntax.", parameter);
    }
}
