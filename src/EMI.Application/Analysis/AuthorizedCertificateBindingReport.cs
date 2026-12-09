using EMI.Domain;

namespace EMI.Application.Analysis;

public enum CertificateBindingSource { LocalIisDeclaration, LocalHttpSysDeclaration, RemoteOrShared }
public enum CertificateBindingProtocol { Http, Https }
public readonly record struct CertificateBindingDeclaration(Guid Scope, Guid Binding, CertificateBindingSource Source,
    CertificateBindingProtocol Protocol, ApprovedCertificateStore? Store, Guid? PublicCertificateReference);

/// <summary>Correlates supplied local declarations and public certificate references offline.</summary>
public static class AuthorizedCertificateBindingReport
{
    private const int MaximumBindings = 128;

    public static Collection Project(Guid approvedScope, IReadOnlyList<Guid> approvedBindings,
        IReadOnlyList<CertificateBindingDeclaration> declarations, IReadOnlyList<ApprovedCertificateStore> approvedStores,
        IReadOnlyList<CertificateStoreObservation> stores, DateTimeOffset evidenceAt)
    {
        ArgumentNullException.ThrowIfNull(approvedBindings);
        ArgumentNullException.ThrowIfNull(declarations);
        if (evidenceAt == default)
            throw new ArgumentOutOfRangeException(nameof(evidenceAt));
        const string guidance = "Offline local binding declarations only. No listener, trust, TLS handshake or private key was assessed.";
        if (approvedBindings.Count > MaximumBindings || declarations.Count > MaximumBindings * 2)
            return new(RunStatus.Partial, guidance, [], "CertificateBindingLimitExceeded");

        var selected = approvedBindings.ToHashSet();
        if (approvedScope == Guid.Empty || selected.Count == 0 || selected.Contains(Guid.Empty) ||
            selected.Count != approvedBindings.Count)
            return new(RunStatus.Skipped, guidance, [], "CertificateBindingScopeNotApproved");

        var storeEvidence = CertificateStoreAssociationReport.Project(approvedStores, stores, evidenceAt);
        var storeStates = storeEvidence.Observations.Where(row => row.Field == "storeCoverage")
            .ToDictionary(row => row.Entity, row => row.Value as string, StringComparer.Ordinal);
        var membership = storeEvidence.Observations.Where(row => row.Field.StartsWith("seenIn.", StringComparison.Ordinal) &&
            row.Value is true).Select(row => (row.Entity, row.Field)).ToHashSet();
        var byBinding = declarations.Where(row => row.Scope == approvedScope && selected.Contains(row.Binding) &&
            row.Source is CertificateBindingSource.LocalIisDeclaration or CertificateBindingSource.LocalHttpSysDeclaration)
            .GroupBy(row => row.Binding).ToDictionary(group => group.Key, group => group.Distinct().Take(2).ToArray());
        var at = evidenceAt.ToUniversalTime();
        const string source = "Scoped offline TLS binding declarations";
        var rows = new List<Observation>();
        bool complete = true;
        foreach (var binding in selected.Order())
        {
            string state;
            string entity = "pki.binding." + binding.ToString("N");
            ApprovedCertificateStore? linkedStore = null;
            if (!byBinding.TryGetValue(binding, out var candidates))
                state = "NotCollected";
            else if (candidates.Length != 1)
                state = "Ambiguous";
            else
            {
                var claim = candidates[0];
                if (!Enum.IsDefined(claim.Protocol) || claim.Protocol == CertificateBindingProtocol.Http &&
                    (claim.Store.HasValue || claim.PublicCertificateReference.HasValue))
                    state = "Invalid";
                else if (claim.Protocol == CertificateBindingProtocol.Http)
                    state = "NotApplicable";
                else if (claim.Store is not { } store || claim.PublicCertificateReference is not Guid reference || reference == Guid.Empty ||
                    !storeStates.TryGetValue("pki.store." + store, out var coverage))
                    state = "Unresolved";
                else if (membership.Contains(("pki.publicReference." + reference.ToString("N"), "seenIn." + store)))
                {
                    state = "ObservedPublicAssociation";
                    linkedStore = store;
                }
                else
                    state = coverage == "Complete" ? "NotObservedInSelectedStore" : "Unresolved";
            }

            complete &= state is "ObservedPublicAssociation" or "NotApplicable" or "NotObservedInSelectedStore";
            rows.Add(Field(entity, "bindingAssociation", state));
            rows.Add(Field(entity, "observedStore", linkedStore?.ToString()));
        }
        return new(complete ? RunStatus.Success : RunStatus.Partial, guidance, rows.AsReadOnly());

        Observation Field(string entity, string field, object? value) =>
            new(entity, field, value, source, at, ValueStatus: value is null ? "Unresolved" : "Present",
                EvidenceType: "Inferred", Classification: DataClassification.Restricted);
    }
}
