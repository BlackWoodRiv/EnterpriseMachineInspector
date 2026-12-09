namespace EMI.Application.Analysis;

public enum OwnershipCoverage { NotApproved, NotSupported, AccessDenied, Observed }

public sealed record OwnershipObservation(Guid ScopeId, OwnershipCoverage Coverage, bool? OwnerPresent = null,
    bool? GroupPresent = null);

public sealed record OwnershipAssessment(OwnershipCoverage Coverage, bool? OwnerPresent, bool? GroupPresent);

/// <summary>Normalizes an independently supplied approved ownership observation without identities or ACL values.</summary>
public static class ScopedOwnershipEvidence
{
    public static OwnershipAssessment Assess(Guid approvedScope, OwnershipObservation supplied)
    {
        ArgumentNullException.ThrowIfNull(supplied);
        if (approvedScope == Guid.Empty || supplied.ScopeId != approvedScope)
            return new(OwnershipCoverage.NotApproved, null, null);
        if (!Enum.IsDefined(supplied.Coverage) ||
            (supplied.Coverage != OwnershipCoverage.Observed &&
                (supplied.OwnerPresent.HasValue || supplied.GroupPresent.HasValue)))
            throw new ArgumentException("Ownership coverage contradicts the supplied evidence.", nameof(supplied));
        return new(supplied.Coverage, supplied.OwnerPresent, supplied.GroupPresent);
    }
}
