namespace EMI.Application.Analysis;

[Flags]
public enum ApprovedShareFields { None = 0, Path = 1, Description = 2 }

public enum ShareFieldEvidence { Unavailable, AccessDenied, ObservedAbsent, ObservedPresent }
public enum ShareFieldCoverage { NotApproved, Unavailable, AccessDenied, ObservedAbsent, ObservedPresent }

public sealed record ShareMetadataApproval(Guid ScopeId, Guid ShareId, ApprovedShareFields Fields);
public sealed record ShareMetadataObservation(Guid ScopeId, Guid ShareId, ShareFieldEvidence PathPresence,
    ShareFieldEvidence DescriptionPresence);
public sealed record ShareMetadataCoverage(ShareFieldCoverage Path, ShareFieldCoverage Description);

/// <summary>Projects typed field presence within one exact approved share scope. No fields are read here.</summary>
public static class ShareMetadataScope
{
    public static ShareMetadataCoverage Assess(ShareMetadataApproval approval, ShareMetadataObservation observed)
    {
        ArgumentNullException.ThrowIfNull(approval);
        ArgumentNullException.ThrowIfNull(observed);
        if ((approval.Fields & ~(ApprovedShareFields.Path | ApprovedShareFields.Description)) != 0)
            throw new ArgumentException("Only recognized share fields can be approved.", nameof(approval));
        if (approval.ScopeId == Guid.Empty || approval.ShareId == Guid.Empty ||
            approval.ScopeId != observed.ScopeId || approval.ShareId != observed.ShareId)
            return new(ShareFieldCoverage.NotApproved, ShareFieldCoverage.NotApproved);
        return new(Project((approval.Fields & ApprovedShareFields.Path) != 0, observed.PathPresence),
            Project((approval.Fields & ApprovedShareFields.Description) != 0, observed.DescriptionPresence));
    }

    private static ShareFieldCoverage Project(bool allowed, ShareFieldEvidence presence) => !allowed
        ? ShareFieldCoverage.NotApproved
        : presence switch
        {
            ShareFieldEvidence.Unavailable => ShareFieldCoverage.Unavailable,
            ShareFieldEvidence.AccessDenied => ShareFieldCoverage.AccessDenied,
            ShareFieldEvidence.ObservedAbsent => ShareFieldCoverage.ObservedAbsent,
            ShareFieldEvidence.ObservedPresent => ShareFieldCoverage.ObservedPresent,
            _ => throw new ArgumentOutOfRangeException(nameof(presence))
        };
}
