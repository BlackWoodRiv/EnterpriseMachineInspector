using EMI.Domain;

namespace EMI.Application.Analysis;

/// <summary>Normalized evidence for an independently approved opaque log source.
/// No file names, configuration text, or log records are included.</summary>
public readonly record struct SuppliedLogSourceProvenance(Guid Snapshot, LogSourceDeclaration Declaration);

public static class ApprovedLogSourceProvenance
{
    public static string Classify(Guid scope, Guid snapshot, Guid source, LogSourceApproval approval,
        SuppliedLogSourceProvenance? supplied, DateTimeOffset asOf)
    {
        if (scope == Guid.Empty || snapshot == Guid.Empty || source == Guid.Empty ||
            approval.Scope != scope || approval.Source != source ||
            !Enum.IsDefined(approval.Kind) || approval.GrantedAt == default ||
            approval.ExpiresAt <= approval.GrantedAt || asOf < approval.GrantedAt || asOf >= approval.ExpiresAt)
            return "ScopeNotApproved";
        if (supplied is not { } sample) return "NotCollected";
        var declaration = sample.Declaration;
        if (sample.Snapshot != snapshot || declaration.Scope != scope ||
            declaration.Source != source || declaration.Kind != approval.Kind)
            return "ScopeMismatch";
        if (declaration.CapturedAt < approval.GrantedAt || declaration.CapturedAt > asOf)
            return "OutsideCaptureWindow";
        if (!Enum.IsDefined(declaration.State)) return "InvalidEvidence";
        var counts = ApplicationLogSourceManifest.Summarize(scope, asOf, [approval], [declaration]);
        if (counts.InvalidScope || counts.LimitExceeded || counts.Rejected != 0) return "InvalidEvidence";
        return declaration.State.ToString();
    }
}
