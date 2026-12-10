using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

public sealed record ApprovedCertificateStoreScope(Guid Scope, Guid Snapshot, DateTimeOffset StartsAt,
    DateTimeOffset ExpiresAt, IReadOnlyList<ApprovedCertificateStore> Stores);
public sealed record SuppliedCertificateStoreSnapshot(Guid Scope, Guid Snapshot, DateTimeOffset CapturedAt,
    IReadOnlyList<CertificateStoreObservation> StoreEvidence);

/// <summary>Projects already supplied public memberships through the normal report, preserving per-store coverage
/// and replacing internal cross-store keys with report-local ordinals. Never opens a store or checks trust.</summary>
public sealed class ScopedCertificateStoreCollector(ApprovedCertificateStoreScope? approval,
    Func<ApprovedCertificateStoreScope, CancellationToken, ValueTask<SuppliedCertificateStoreSnapshot?>> provider,
    TimeProvider clock) : ICollector
{
    private static readonly int StoreCount = Enum.GetValues<ApprovedCertificateStore>().Length;
    private const string KeyPrefix = "pki.publicReference.";
    private const string Coverage = "Approved supplied public certificate-store memberships only. No private-key access or trust conclusion.";
    private readonly ApprovedCertificateStoreScope? scope = Freeze(approval);
    private readonly Func<ApprovedCertificateStoreScope, CancellationToken, ValueTask<SuppliedCertificateStoreSnapshot?>> read =
        provider ?? throw new ArgumentNullException(nameof(provider));
    private readonly TimeProvider time = clock ?? throw new ArgumentNullException(nameof(clock));

    public CollectorDescriptor Descriptor { get; } = new("17", "Certificates and PKI");

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var started = time.GetUtcNow();
        if (scope is not { } allowed || started < allowed.StartsAt || started >= allowed.ExpiresAt)
            return new(RunStatus.Skipped, Coverage, [], "CertificateStoreScopeNotApproved");
        var supplied = await read(allowed, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        var now = time.GetUtcNow();
        if (now < started || now >= allowed.ExpiresAt)
            return Reject("CertificateStoreScopeExpired");
        if (supplied is null)
            return Reject("CertificateStoreEvidenceNotCollected");
        if (supplied.Scope != allowed.Scope || supplied.Snapshot != allowed.Snapshot ||
            supplied.CapturedAt < allowed.StartsAt || supplied.CapturedAt > now)
            return Reject("CertificateStoreSnapshotMismatch");
        if (supplied.StoreEvidence is null)
            return Reject("CertificateStoreScopeLimitExceeded");
        var projection = CertificateStoreAssociationReport.Project(allowed.Stores, supplied.StoreEvidence,
            supplied.CapturedAt, allowed.StartsAt, cancellationToken);
        var ordinals = new Dictionary<string, string>(StringComparer.Ordinal);
        var observations = projection.Observations.Select(Anonymize).ToArray();
        return new(RunStatus.Partial, Coverage, Array.AsReadOnly(observations), projection.ErrorCode);

        Observation Anonymize(Observation row)
        {
            if (!row.Entity.StartsWith(KeyPrefix, StringComparison.Ordinal))
                return row;
            if (!ordinals.TryGetValue(row.Entity, out var ordinal))
            {
                ordinal = FormattableString.Invariant($"pki.reportMember.{ordinals.Count + 1}");
                ordinals.Add(row.Entity, ordinal);
            }
            return row with { Entity = ordinal };
        }
    }

    private static Collection Reject(string code) => new(RunStatus.Partial, Coverage, [], code);

    private static ApprovedCertificateStoreScope? Freeze(ApprovedCertificateStoreScope? value)
    {
        if (value is null || value.Scope == Guid.Empty || value.Snapshot == Guid.Empty || value.StartsAt == default ||
            value.ExpiresAt <= value.StartsAt || value.Stores is not { Count: > 0 } || value.Stores.Count > StoreCount)
            return null;
        var stores = value.Stores.Take(StoreCount + 1).ToArray();
        if (stores.Length != value.Stores.Count || stores.Any(store => !Enum.IsDefined(store)) ||
            stores.Distinct().Count() != stores.Length)
            return null;
        return value with { Stores = Array.AsReadOnly(stores) };
    }
}
