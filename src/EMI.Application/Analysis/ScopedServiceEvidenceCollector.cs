using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

public sealed record ApprovedSuppliedServiceScope(Guid Scope, Guid Snapshot, Guid Service,
    DateTimeOffset StartsAt, DateTimeOffset ExpiresAt);
public sealed record SuppliedServiceConfigurationSnapshot(Guid Snapshot, SuppliedServiceConfiguration Declaration);
public readonly record struct SuppliedServiceScanInputs(
    IReadOnlyList<SuppliedServiceOrigin<bool>>? Catalog = null,
    IReadOnlyList<SuppliedServiceOrigin<SuppliedServicePublisher>>? Publishers = null,
    SuppliedServiceConfigurationSnapshot? Configuration = null);

/// <summary>Reports supplied origin and configuration for one explicitly approved service. No live provider or service access.</summary>
public sealed class ScopedServiceEvidenceCollector(ApprovedSuppliedServiceScope? approval,
    Func<ApprovedSuppliedServiceScope, CancellationToken, ValueTask<SuppliedServiceScanInputs>> provider,
    TimeProvider clock) : ICollector
{
    private readonly Func<ApprovedSuppliedServiceScope, CancellationToken, ValueTask<SuppliedServiceScanInputs>> read =
        provider ?? throw new ArgumentNullException(nameof(provider));
    private readonly TimeProvider time = clock ?? throw new ArgumentNullException(nameof(clock));

    public CollectorDescriptor Descriptor { get; } = new("09", "Windows services");

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var started = time.GetUtcNow();
        if (approval is null || approval.Scope == Guid.Empty || approval.Snapshot == Guid.Empty ||
            approval.Service == Guid.Empty || approval.StartsAt == default ||
            started < approval.StartsAt || started >= approval.ExpiresAt)
            return new(RunStatus.Skipped, "An active explicit scope is required for supplied service evidence.",
                [], "ServiceEvidenceScopeNotApproved");

        var supplied = await read(approval, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        var asOf = time.GetUtcNow();
        if (asOf < started || asOf >= approval.ExpiresAt)
            return new(RunStatus.Partial, "The approved service evidence window closed before acceptance.",
                [], "ServiceEvidenceWindowClosed");

        var rows = new List<Observation>();
        Add("origin", ApprovedServiceOriginReport.Project(approval.Scope, approval.Snapshot, approval.StartsAt, asOf,
            [approval.Service], supplied.Catalog ?? [], supplied.Publishers ?? []));
        var config = supplied.Configuration;
        if (config is not null && (config.Snapshot != approval.Snapshot || config.Declaration is null ||
            config.Declaration.ObservedAt < approval.StartsAt))
            Add("configuration", new(RunStatus.Partial, "The supplied declaration did not match the approval window or snapshot.",
                [], "ServiceConfigurationScopeMismatch"));
        else
            Add("configuration", ApprovedServiceConfigurationReport.Project(approval.Scope, approval.Service, asOf, config?.Declaration));

        return new(RunStatus.Partial,
            "Approved supplied service declarations only. No live service enumeration or service action.", rows.AsReadOnly());

        void Add(string group, Collection report)
        {
            rows.Add(new("services.approvedCoverage", group, report.Status.ToString(),
                "Supplied service evidence coverage", asOf, EvidenceType: "Inferred", Classification: DataClassification.Restricted));
            rows.AddRange(report.Observations);
        }
    }
}
