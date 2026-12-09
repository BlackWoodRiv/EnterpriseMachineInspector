using System.Globalization;
using EMI.Domain;

namespace EMI.Application.Analysis;

public sealed record ShareAclApproval(Guid Scope, Guid Share, Guid? ApprovedNtfsReference);
public sealed record ShareAclObservation(Guid Scope, Guid Share, DateTimeOffset ObservedAt, AclEntryEvidence Acl);
public enum NtfsReferenceStatus { Observed, AccessDenied, Unavailable }
public sealed record ShareNtfsReference(Guid Scope, Guid Share, Guid Reference, DateTimeOffset ObservedAt,
    NtfsReferenceStatus Status);

/// <summary>Projects supplied share-level DACL evidence and a separately identified NTFS reference, not effective access.</summary>
public static class ApprovedShareAclEvidence
{
    private const string ShareSource = "Approved supplied local share DACL";
    private const string NtfsSource = "Separate approved related NTFS evidence reference";

    public static Collection Project(ShareAclApproval approval, ShareAclObservation share, ShareNtfsReference? ntfs)
    {
        ArgumentNullException.ThrowIfNull(approval);
        ArgumentNullException.ThrowIfNull(share);
        ArgumentNullException.ThrowIfNull(share.Acl);
        if (approval.Scope == Guid.Empty || approval.Share == Guid.Empty || share.Scope != approval.Scope ||
            share.Share != approval.Share || share.ObservedAt == default || approval.ApprovedNtfsReference == Guid.Empty)
            return new(RunStatus.Partial, "No approved local share permission evidence.", [], "ShareAclScopeNotApproved");

        var at = share.ObservedAt.ToUniversalTime();
        var rows = new List<Observation>();
        const string shareEntity = "share.acl";
        const string ntfsEntity = "share.ntfsRelation";
        var acl = share.Acl;
        bool observed = acl.Status == AclObservationStatus.Observed;
        Add(shareEntity, "shareAclStatus", acl.Status.ToString(), ShareSource, at);
        Add(shareEntity, "shareAceCount", observed ? acl.Entries.Count : null, ShareSource, at,
            observed ? "Present" : "NotCollected");
        for (int i = 0; i < acl.Entries.Count; i++)
        {
            var entry = acl.Entries[i];
            string id = shareEntity + ".ace:" + i.ToString(CultureInfo.InvariantCulture);
            Add(id, "shareAceKind", entry.Kind.ToString(), ShareSource, at);
            Add(id, "shareAceFlags", entry.Inheritance.ToString(), ShareSource, at);
            Add(id, "shareAcePrincipalReference", entry.PrincipalReference?.ToString("N"), ShareSource, at,
                entry.PrincipalReference is null ? "Unresolved" : "Present");
            Add(id, "shareAceMask", entry.AccessMask, ShareSource, at,
                entry.AccessMask is null ? "Unresolved" : "Present");
        }

        string relation = "NotApproved";
        string? reference = null;
        var ntfsAt = at;
        if (approval.ApprovedNtfsReference is Guid approvedReference)
        {
            if (ntfs is null)
                relation = "NotCollected";
            else if (ntfs.Scope != approval.Scope || ntfs.Share != approval.Share || ntfs.Reference != approvedReference ||
                     ntfs.ObservedAt == default || !Enum.IsDefined(ntfs.Status))
                relation = "Unresolved";
            else
            {
                relation = ntfs.Status.ToString();
                ntfsAt = ntfs.ObservedAt.ToUniversalTime();
                if (ntfs.Status == NtfsReferenceStatus.Observed)
                    reference = ntfs.Reference.ToString("N");
            }
        }
        Add(ntfsEntity, "ntfsReferenceStatus", relation, NtfsSource, ntfsAt);
        Add(ntfsEntity, "ntfsEvidenceReference", reference, NtfsSource, ntfsAt,
            reference is null ? "NotCollected" : "Present");

        bool complete = observed && acl.Entries.All(entry => entry.Kind != AclEntryKind.Unsupported) &&
            (approval.ApprovedNtfsReference is null || reference is not null);
        return new(complete ? RunStatus.Success : RunStatus.Partial,
            "Share-level ACL and related NTFS reference remain separate. No combined permissions or effective network access are inferred.",
            rows.AsReadOnly());

        void Add(string entity, string field, object? value, string source, DateTimeOffset timestamp,
            string status = "Present") => rows.Add(new(entity, field, value, source, timestamp,
            ValueStatus: status, Classification: DataClassification.Restricted));
    }
}
