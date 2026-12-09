using EMI.Domain;

namespace EMI.Application.Analysis;

/// <summary>A supplied local mapping. Neither this SID nor an account name is exported.</summary>
public readonly record struct AclPrincipalSidBinding(Guid Scope, Guid PrincipalReference, string? Sid);

/// <summary>Resolves a bounded offline SID subset for approved, already-normalized ACL entries.</summary>
public static class ApprovedAclPrincipalEvidence
{
    public static Collection Project(Guid approvedScope, Guid evidenceScope, AclEntryEvidence acl,
        IReadOnlyList<AclPrincipalSidBinding> bindings, DateTimeOffset evidenceAt)
    {
        ArgumentNullException.ThrowIfNull(acl);
        ArgumentNullException.ThrowIfNull(bindings);
        if (approvedScope == Guid.Empty || evidenceScope != approvedScope || evidenceAt == default)
            return new(RunStatus.Partial, "No approved local ACL principal evidence.", [], "AclPrincipalScopeNotApproved");
        if (bindings.Count > AclEntryEvidence.MaximumEntries)
            return new(RunStatus.Partial, "The supplied principal binding limit was exceeded.", [], "AclPrincipalLimit");
        if (acl.Status != AclObservationStatus.Observed)
            return new(RunStatus.Partial, $"ACL principal evidence was not observed ({acl.Status}).", [],
                "AclPrincipalEvidenceUnavailable");

        var supplied = new Dictionary<Guid, (string? Sid, bool Conflict)>();
        foreach (var binding in bindings)
        {
            if (binding.Scope != approvedScope || binding.PrincipalReference == Guid.Empty)
                continue;
            if (supplied.TryGetValue(binding.PrincipalReference, out var previous))
                supplied[binding.PrincipalReference] = (previous.Sid,
                    previous.Conflict || !string.Equals(previous.Sid, binding.Sid, StringComparison.Ordinal));
            else
                supplied.Add(binding.PrincipalReference, (binding.Sid, false));
        }

        const string source = "Scoped ACL principal references and supplied offline SID bindings";
        var at = evidenceAt.ToUniversalTime();
        var rows = new List<Observation>();
        var seen = new HashSet<Guid>();
        bool incomplete = false;
        foreach (var entry in acl.Entries)
        {
            if (entry.PrincipalReference is not Guid principal || !seen.Add(principal))
                continue;
            string entity = "acl.principal:" + principal.ToString("N");
            string? category = null;
            string state;
            if (!supplied.TryGetValue(principal, out var mapping) || (mapping.Sid is null && !mapping.Conflict))
                state = "BindingMissing";
            else if (mapping.Conflict)
                state = "AmbiguousBinding";
            else if (!CanonicalWindowsSid.IsDecimal(mapping.Sid))
                state = "InvalidSid";
            else
            {
                category = KnownRole(mapping.Sid!);
                state = category is null ? "UnsupportedSid" : "ResolvedWellKnownRole";
            }

            incomplete |= category is null;
            rows.Add(new(entity, "principalResolution", state, source, at, Classification: DataClassification.Restricted));
            rows.Add(new(entity, "principalRole", category, source, at,
                ValueStatus: category is null ? "Unresolved" : "Present", EvidenceType: "Inferred",
                Classification: DataClassification.Restricted));
        }

        return new(incomplete ? RunStatus.Partial : RunStatus.Success,
            "Approved local ACL reference metadata only. Unresolved references retain opaque identities; no account lookup or access decision.",
            rows.AsReadOnly());
    }

    private static string? KnownRole(string sid) => sid switch
    {
        "S-1-1-0" => "Everyone",
        "S-1-5-7" => "Anonymous",
        "S-1-5-11" => "AuthenticatedUsers",
        "S-1-5-18" => "System",
        "S-1-5-19" => "LocalService",
        "S-1-5-20" => "NetworkService",
        "S-1-5-32-544" => "BuiltinAdministrators",
        "S-1-5-32-545" => "BuiltinUsers",
        "S-1-5-32-546" => "BuiltinGuests",
        _ => null
    };

}
