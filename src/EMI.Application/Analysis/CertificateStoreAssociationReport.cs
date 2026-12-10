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
    private const int MaximumKeysPerRow = 256;
    private const int MaximumRowsPerStore = 2;
    private static readonly ApprovedCertificateStore[] Stores = Enum.GetValues<ApprovedCertificateStore>();

    public static Collection Project(IReadOnlyCollection<ApprovedCertificateStore> approvedStores,
        IReadOnlyList<CertificateStoreObservation> supplied, DateTimeOffset evidenceAt, DateTimeOffset? notBefore = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(approvedStores);
        ArgumentNullException.ThrowIfNull(supplied);
        if (evidenceAt == default)
            throw new ArgumentOutOfRangeException(nameof(evidenceAt));
        const string guidance = "Supplied public certificate store associations only. No private-key access or trust conclusion.";
        if (notBefore > evidenceAt)
            return new(RunStatus.Skipped, guidance, [], "InvalidCertificateStoreScope");
        int maximumBatchRows = Stores.Length * MaximumRowsPerStore;
        Collection BatchLimitExceeded() => new(RunStatus.Partial, guidance, [], "CertificateStoreScopeLimitExceeded");
        if (supplied.Count > maximumBatchRows)
            return BatchLimitExceeded();
        var approved = approvedStores.ToHashSet();
        if (approved.Count == 0 || approved.Count != approvedStores.Count || approved.Any(store => !Enum.IsDefined(store)))
            return new(RunStatus.Skipped, guidance, [], "InvalidCertificateStoreScope");

        const string source = "Scoped public certificate store evidence";
        const string summary = "pki.associations";
        var at = evidenceAt.ToUniversalTime();
        var rows = new List<Observation>();
        var byStore = new Dictionary<ApprovedCertificateStore, List<CertificateStoreObservation>>();
        int scanned = 0, outside = 0;
        foreach (var row in supplied)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (++scanned > maximumBatchRows)
                return BatchLimitExceeded();
            if (row is null || !approved.Contains(row.Store))
            {
                outside++;
                continue;
            }

            if (!byStore.TryGetValue(row.Store, out var group))
                byStore.Add(row.Store, group = []);
            group.Add(row);
        }

        var associations = new Dictionary<Guid, List<ApprovedCertificateStore>>();
        bool complete = outside == 0;
        foreach (var store in approved.Order())
        {
            cancellationToken.ThrowIfCancellationRequested();
            string state;
            int? count = null;
            int identicalRowsCollapsed = 0;
            if (!byStore.TryGetValue(store, out var candidates))
                state = "NotCollected";
            else if (candidates.Count > MaximumRowsPerStore)
                state = "StoreRowLimitExceeded";
            else
            {
                var evidence = candidates.Select(ReadMembership).ToArray();
                var first = evidence[0];
                if (evidence.Any(item => item.State == "StoreKeyLimitExceeded"))
                    state = "StoreKeyLimitExceeded";
                else if (evidence.Length > 1 && (!first.Valid || !evidence[1].Valid ||
                    first.CapturedAt != evidence[1].CapturedAt || first.State != evidence[1].State ||
                    !first.Keys.SetEquals(evidence[1].Keys)))
                    state = "Ambiguous";
                else
                {
                    state = first.State;
                    identicalRowsCollapsed = evidence.Length - 1;
                    if (state is nameof(CertificateStoreCoverage.Complete) or nameof(CertificateStoreCoverage.Partial))
                    {
                        count = first.Keys.Count;
                        foreach (var key in first.Keys)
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
            rows.Add(Field(entity, "identicalStoreRowsCollapsed", identicalRowsCollapsed, "count"));
        }

        (string State, bool Valid, DateTimeOffset CapturedAt, HashSet<Guid> Keys) ReadMembership(CertificateStoreObservation row)
        {
            var capturedAt = row.CapturedAt ?? evidenceAt;
            if (capturedAt == default || capturedAt < notBefore || capturedAt > evidenceAt)
                return ("OutsideCaptureWindow", false, capturedAt, []);
            if (row.OpaquePublicCertificateKeys is not { } suppliedKeys)
                return ("Invalid", false, capturedAt, []);
            if (suppliedKeys.Count > MaximumKeysPerRow)
                return ("StoreKeyLimitExceeded", false, capturedAt, []);

            int keysRead = 0;
            var keys = new HashSet<Guid>();
            foreach (var key in suppliedKeys)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (++keysRead > MaximumKeysPerRow)
                    return ("StoreKeyLimitExceeded", false, capturedAt, []);
                keys.Add(key);
            }

            if (!Enum.IsDefined(row.Coverage) || keys.Contains(Guid.Empty) ||
                (row.Coverage is CertificateStoreCoverage.AccessDenied or CertificateStoreCoverage.Unavailable && keys.Count > 0))
                return ("Invalid", false, capturedAt, []);
            return (row.Coverage.ToString(), true, capturedAt, keys);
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
