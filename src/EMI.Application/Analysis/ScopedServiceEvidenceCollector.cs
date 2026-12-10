using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

public sealed record ApprovedSuppliedServiceScope(Guid Scope, Guid Snapshot, Guid Service,
    DateTimeOffset StartsAt, DateTimeOffset ExpiresAt)
{
    /// <summary>Additional opaque services approved for origin evidence only, not configuration.</summary>
    public IReadOnlyList<Guid>? AdditionalOriginServices { get; init; }
}
public sealed record SuppliedServiceConfigurationSnapshot(Guid Snapshot, SuppliedServiceConfiguration Declaration);
public readonly record struct SuppliedServiceScanInputs(
    IReadOnlyList<SuppliedServiceOrigin<bool>>? Catalog = null,
    IReadOnlyList<SuppliedServiceOrigin<SuppliedServicePublisher>>? Publishers = null,
    SuppliedServiceConfigurationSnapshot? Configuration = null);

/// <summary>Reports a supplied origin batch and configuration for its explicitly approved primary service. No live provider or service access.</summary>
public sealed class ScopedServiceEvidenceCollector(ApprovedSuppliedServiceScope? approval,
    Func<ApprovedSuppliedServiceScope, CancellationToken, ValueTask<SuppliedServiceScanInputs>> provider,
    TimeProvider clock) : ICollector
{
    private const int MaximumOriginServices = 128;
    private const int MaximumOriginRows = 256;
    private readonly ApprovedSuppliedServiceScope? approved = Freeze(approval);
    private readonly Func<ApprovedSuppliedServiceScope, CancellationToken, ValueTask<SuppliedServiceScanInputs>> read =
        provider ?? throw new ArgumentNullException(nameof(provider));
    private readonly TimeProvider time = clock ?? throw new ArgumentNullException(nameof(clock));

    public CollectorDescriptor Descriptor { get; } = new("09", "Windows services");

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var started = time.GetUtcNow();
        if (approved is null || started < approved.StartsAt || started >= approved.ExpiresAt)
            return new(RunStatus.Skipped, "An active explicit scope is required for supplied service evidence.",
                [], "ServiceEvidenceScopeNotApproved");

        var supplied = await read(approved, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        var asOf = time.GetUtcNow();
        if (asOf < started || asOf >= approved.ExpiresAt)
            return new(RunStatus.Partial, "The approved service evidence window closed before acceptance.",
                [], "ServiceEvidenceWindowClosed");

        var rows = new List<Observation>();
        var catalog = Bound(supplied.Catalog, "catalogSourceLimit");
        var publishers = Bound(supplied.Publishers, "publisherSourceLimit");
        Add("origin", ApprovedServiceOriginReport.Project(approved.Scope, approved.Snapshot, approved.StartsAt, asOf,
            [approved.Service, .. approved.AdditionalOriginServices ?? []], catalog, publishers));
        var config = supplied.Configuration;
        if (config is not null && (config.Snapshot != approved.Snapshot || config.Declaration is null ||
            config.Declaration.ObservedAt < approved.StartsAt))
            Add("configuration", new(RunStatus.Partial, "The supplied declaration did not match the approval window or snapshot.",
                [], "ServiceConfigurationScopeMismatch"));
        else
            Add("configuration", ApprovedServiceConfigurationReport.Project(approved.Scope, approved.Service, asOf, config?.Declaration));

        return new(RunStatus.Partial,
            "Approved supplied service declarations only. No live service enumeration or service action.", rows.AsReadOnly());

        IReadOnlyList<SuppliedServiceOrigin<T>> Bound<T>(IReadOnlyList<SuppliedServiceOrigin<T>>? input, string field)
            where T : struct
        {
            if (input is null)
                return [];
            var captured = input.Count > MaximumOriginRows ? null : input.Take(MaximumOriginRows + 1).ToArray();
            if (captured is { Length: <= MaximumOriginRows })
                return captured;
            rows.Add(new("services.approvedCoverage", field, "OutsideSourceBudget",
                "Supplied service evidence coverage", asOf, EvidenceType: "Inferred", Classification: DataClassification.Restricted));
            return [];
        }

        void Add(string group, Collection report)
        {
            rows.Add(new("services.approvedCoverage", group, report.Status.ToString(),
                "Supplied service evidence coverage", asOf, EvidenceType: "Inferred", Classification: DataClassification.Restricted));
            rows.AddRange(report.Observations);
        }
    }

    private static ApprovedSuppliedServiceScope? Freeze(ApprovedSuppliedServiceScope? scope)
    {
        if (scope is null || scope.Scope == Guid.Empty || scope.Snapshot == Guid.Empty ||
            scope.Service == Guid.Empty || scope.StartsAt == default || scope.ExpiresAt <= scope.StartsAt)
            return null;
        if (scope.AdditionalOriginServices is not { } extra)
            return scope;
        if (extra.Count >= MaximumOriginServices)
            return null;
        var copy = extra.Take(MaximumOriginServices).ToArray();
        if (copy.Length >= MaximumOriginServices || copy.Any(id => id == Guid.Empty || id == scope.Service) ||
            copy.Distinct().Count() != copy.Length)
            return null;
        return scope with { AdditionalOriginServices = Array.AsReadOnly(copy) };
    }
}
