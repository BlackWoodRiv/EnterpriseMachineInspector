using EMI.Domain;

namespace EMI.Application.Analysis;

public enum AclEstimateMembership { Enabled, DenyOnly, Disabled }
public readonly record struct AclEstimatePrincipal(Guid Reference, AclEstimateMembership Membership);
public enum AclAccessEstimateState { EstimatedAllowed, EstimatedDenied, NotGrantedBySuppliedAcl, Indeterminate }

/// <summary>Conservative offline estimate for a narrow file DACL subset, never an authorization decision.</summary>
public static class ApprovedAclAccessEstimate
{
    // Specific FILE_READ_DATA, FILE_WRITE_DATA, FILE_APPEND_DATA and FILE_EXECUTE only.
    public const uint SupportedAccess = 0x27;

    public static Collection Project(Guid approvedScope, Guid evidenceScope, AclEntryEvidence acl,
        IReadOnlyList<AclEstimatePrincipal> principals, bool supportedTokenComplete, uint requested,
        DateTimeOffset evidenceAt)
    {
        ArgumentNullException.ThrowIfNull(acl);
        ArgumentNullException.ThrowIfNull(principals);
        if (approvedScope == Guid.Empty || evidenceScope != approvedScope || evidenceAt == default)
            return new(RunStatus.Partial, "No approved local access estimate evidence.", [], "AclEstimateScopeNotApproved");

        var (state, reason) = Evaluate();
        const string evidence = "Approved supplied ACL and token evidence, ordered DACL subset";
        var at = evidenceAt.ToUniversalTime();
        return new(state == AclAccessEstimateState.Indeterminate ? RunStatus.Partial : RunStatus.Success,
            "Offline file DACL estimate only. No actual access decision, native AccessCheck parity, or permission change.",
            [
                new("acl.accessEstimate", "estimateState", state.ToString(), evidence, at,
                    EvidenceType: "Inferred", Classification: DataClassification.Restricted),
                new("acl.accessEstimate", "estimateReason", reason, evidence, at,
                    EvidenceType: "Inferred", Classification: DataClassification.Restricted)
            ]);

        (AclAccessEstimateState, string) Evaluate()
        {
            if (requested == 0 || (requested & ~SupportedAccess) != 0)
                return (AclAccessEstimateState.Indeterminate, "UnsupportedRequestedRights");
            if (acl.Status != AclObservationStatus.Observed)
                return (AclAccessEstimateState.Indeterminate, "DaclNotObserved");
            if (!supportedTokenComplete || principals.Count is 0 or > AclEntryEvidence.MaximumEntries)
                return (AclAccessEstimateState.Indeterminate, "IncompleteSupportedToken");

            var token = new Dictionary<Guid, AclEstimateMembership>();
            foreach (var principal in principals)
                if (principal.Reference == Guid.Empty || !Enum.IsDefined(principal.Membership) ||
                    (!token.TryAdd(principal.Reference, principal.Membership) &&
                     token[principal.Reference] != principal.Membership))
                    return (AclAccessEstimateState.Indeterminate, "InvalidTokenMembership");
            if (!token.ContainsValue(AclEstimateMembership.Enabled))
                return (AclAccessEstimateState.Indeterminate, "IncompleteSupportedToken");
            if (acl.Entries.Any(entry => (entry.Inheritance & AclInheritance.InheritOnly) == 0 &&
                (entry.Kind == AclEntryKind.Unsupported || (entry.AccessMask!.Value & ~SupportedAccess) != 0)))
                return (AclAccessEstimateState.Indeterminate, "UnsupportedApplicableAce");

            uint remaining = requested;
            foreach (var entry in acl.Entries)
            {
                if ((entry.Inheritance & AclInheritance.InheritOnly) != 0 ||
                    !token.TryGetValue(entry.PrincipalReference!.Value, out var membership) ||
                    membership == AclEstimateMembership.Disabled)
                    continue;
                uint bits = entry.AccessMask!.Value & remaining;
                if (entry.Kind == AclEntryKind.Deny && bits != 0)
                    return (AclAccessEstimateState.EstimatedDenied, "OrderedDenyForRemainingRights");
                if (entry.Kind == AclEntryKind.Allow && membership == AclEstimateMembership.Enabled)
                    remaining &= ~bits;
                if (remaining == 0)
                    return (AclAccessEstimateState.EstimatedAllowed, "RequestedRightsGrantedBySuppliedOrder");
            }

            return (AclAccessEstimateState.NotGrantedBySuppliedAcl, "RequestedRightsNotFullyGranted");
        }
    }
}
