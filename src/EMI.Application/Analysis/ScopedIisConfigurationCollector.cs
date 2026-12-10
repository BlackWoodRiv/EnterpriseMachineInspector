using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

public readonly record struct IisConfigurationCollectionScope(Guid Scope, Guid Snapshot, Guid ServerReference, DateTimeOffset ExpiresAt)
{
    public DateTimeOffset? StartsAt { get; init; }
}
public readonly record struct SuppliedIisConfigurationInputs(
    SuppliedIisObservation<IisInstallationEvidence>? Role,
    SuppliedIisObservation<IisConfigurationSource>? Declaration,
    SuppliedIisObservation<SuppliedIisEffectiveRead>? EffectiveRead);

/// <summary>Adapts an explicitly supplied normalized provider to the standard scanner.
/// This collector has no default provider or registration and performs no local or remote reads itself.</summary>
public sealed class ScopedIisConfigurationCollector(
    IisConfigurationCollectionScope approval,
    Func<IisConfigurationCollectionScope, CancellationToken, ValueTask<SuppliedIisConfigurationInputs>> provider,
    TimeProvider clock) : ICollector
{
    private readonly Func<IisConfigurationCollectionScope, CancellationToken, ValueTask<SuppliedIisConfigurationInputs>> read =
        provider ?? throw new ArgumentNullException(nameof(provider));
    private readonly TimeProvider time = clock ?? throw new ArgumentNullException(nameof(clock));

    public CollectorDescriptor Descriptor { get; } = new("11", "IIS");

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var started = time.GetUtcNow();
        if (approval.Scope == Guid.Empty || approval.Snapshot == Guid.Empty || approval.ServerReference == Guid.Empty ||
            approval.ExpiresAt <= started || approval.StartsAt > started || approval.StartsAt == DateTimeOffset.MinValue)
            return new(RunStatus.Skipped, "An active explicit scope is required for supplied IIS configuration evidence.", [],
                "IisConfigurationScopeNotApproved");

        var supplied = await read(approval, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        var completed = time.GetUtcNow();
        if (completed < started || approval.ExpiresAt <= completed)
            return new(RunStatus.Partial, "The approved scope expired before the supplied observations were accepted.", [],
                "IisConfigurationScopeExpired");

        return ApprovedIisConfigurationReport.Project(approval.Scope, approval.Snapshot, approval.ServerReference, completed,
            supplied.Role, supplied.Declaration, supplied.EffectiveRead, approval.StartsAt);
    }
}
