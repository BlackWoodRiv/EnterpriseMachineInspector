using EMI.Domain;

namespace EMI.Application.Analysis;

public enum ApprovedCertificateStore { LocalMachinePersonal, LocalMachineRoot, Intermediate, WebHosting, TrustedPeople }
public enum CertificateStoreCoverage { Complete, Partial, AccessDenied, Unavailable }
public sealed record CertificateStoreObservation(ApprovedCertificateStore Store, CertificateStoreCoverage Coverage,
    IReadOnlyList<Guid> OpaquePublicCertificateKeys)
{
    /// <summary>Optional source timestamp. Batches without one inherit their supplied snapshot timestamp.</summary>
    public DateTimeOffset? CapturedAt { get; init; }
}

/// <summary>Joins supplied opaque public-certificate references across explicitly approved logical stores.</summary>
public static class CertificateStoreAssociationReport
{
    private const int MaximumKeysPerStore = 256;
    private static readonly ApprovedCertificateStore[] Stores = Enum.GetValues<ApprovedCertificateStore>();

    public static Collection Project(IReadOnlyCollection<ApprovedCertificateStore> approvedStores,
        IReadOnlyList<CertificateStoreObservation> supplied, DateTimeOffset evidenceAt, DateTimeOffset? notBefore = null)
    {
        ArgumentNullException.ThrowIfNull(approvedStores);
        ArgumentNullException.ThrowIfNull(supplied);
        if (evidenceAt == default)
            throw new ArgumentOutOfRangeException(nameof(evidenceAt));
        const string guidance = "Supplied public certificate store associations only. No private-key access or trust conclusion.";
        if (notBefore > evidenceAt)
            return new(RunStatus.Skipped, guidance, [], "InvalidCertificateStoreScope");
        if (supplied.Count > Stores.Length * 2)
            return new(RunStatus.Partial, guidance, [], "CertificateStoreScopeLimitExceeded");
        var approved = approvedStores.ToHashSet();
        if (approved.Count == 0 || approved.Count != approvedStores.Count || approved.Any(store => !Enum.IsDefined(store)))
            return new(RunStatus.Skipped, guidance, [], "InvalidCertificateStoreScope");

        const string source = "Scoped public certificate store evidence";
        const string summary = "pki.associations";
        var at = evidenceAt.ToUniversalTime();
        var rows = new List<Observation>();
        var byStore = supplied.Where(row => row is not null && approved.Contains(row.Store)).ToLookup(row => row.Store);
        var associations = new Dictionary<Guid, List<ApprovedCertificateStore>>();
        int outside = supplied.Count - byStore.Sum(group => group.Count());
        bool complete = outside == 0;
        foreach (var store in approved.Order())
        {
            var candidates = byStore[store].Take(2).ToArray();
            string state;
            int? count = null;
            if (candidates.Length == 0)
                state = "NotCollected";
            else if (candidates.Length > 1)
                state = "Ambiguous";
            else
            {
                var value = candidates[0];
                var capturedAt = value.CapturedAt ?? evidenceAt;
                if (capturedAt == default || capturedAt < notBefore || capturedAt > evidenceAt)
                    state = "OutsideCaptureWindow";
                else if (!Enum.IsDefined(value.Coverage) || value.OpaquePublicCertificateKeys is null ||
                    value.OpaquePublicCertificateKeys.Count > MaximumKeysPerStore ||
                    value.OpaquePublicCertificateKeys.Contains(Guid.Empty) ||
                    (value.Coverage is CertificateStoreCoverage.AccessDenied or CertificateStoreCoverage.Unavailable &&
                        value.OpaquePublicCertificateKeys.Count > 0))
                    state = "Invalid";
                else
                {
                    state = value.Coverage.ToString();
                    if (value.Coverage is CertificateStoreCoverage.Complete or CertificateStoreCoverage.Partial)
                    {
                        var keys = value.OpaquePublicCertificateKeys.Distinct().ToArray();
                        count = keys.Length;
                        foreach (var key in keys)
                        {
                            if (!associations.TryGetValue(key, out var seen))
                                associations.Add(key, seen = []);
                            seen.Add(store);
                        }
                    }
                }
            }

            complete &= state == "Complete";
            string entity = "pki.store." + store;
            rows.Add(Field(entity, "storeCoverage", state));
            rows.Add(Field(entity, "observedPublicCertificateCount", count, "count"));
        }

        foreach (var (key, memberships) in associations.OrderBy(pair => pair.Key))
        {
            string entity = "pki.publicReference." + key.ToString("N");
            rows.Add(Field(entity, "observedStoreCount", memberships.Count, "count"));
            foreach (var membership in memberships)
                rows.Add(Field(entity, "seenIn." + membership, true));
        }
        rows.Add(Field(summary, "observedMultipleStoreReferences", associations.Count(pair => pair.Value.Count > 1), "count"));
        rows.Add(Field(summary, "excludedStoreRows", outside, "count"));
        return new(complete ? RunStatus.Success : RunStatus.Partial, guidance, rows.AsReadOnly());

        Observation Field(string entity, string field, object? value, string? unit = null) =>
            new(entity, field, value, source, at, unit, value is null ? "Unresolved" : "Present", "Inferred",
                Classification: DataClassification.Restricted);
    }
}
