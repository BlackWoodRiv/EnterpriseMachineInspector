using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

public readonly record struct SuppliedInstalledUpdateInputs(
    InstalledUpdateSample? InstalledInventory, UpdateHistorySample? History);

/// <summary>Reports explicitly scoped, already supplied KB inventory and update history through a scan.
/// No provider is registered by default; this collector performs no Windows Update or network operations.</summary>
public sealed class ScopedInstalledUpdateCollector(
    Guid scope,
    DateTimeOffset expiresAt,
    Func<Guid, CancellationToken, ValueTask<SuppliedInstalledUpdateInputs>> provider,
    TimeProvider clock,
    DateTimeOffset? startsAt = null) : ICollector
{
    private readonly Func<Guid, CancellationToken, ValueTask<SuppliedInstalledUpdateInputs>> read =
        provider ?? throw new ArgumentNullException(nameof(provider));
    private readonly TimeProvider time = clock ?? throw new ArgumentNullException(nameof(clock));

    public CollectorDescriptor Descriptor { get; } = new("23", "Windows Update");

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var started = time.GetUtcNow();
        if (scope == Guid.Empty || expiresAt <= started || startsAt > started || startsAt == DateTimeOffset.MinValue)
            return new(RunStatus.Skipped, "An active explicit scope is required for supplied Windows Update evidence.",
                [], "UpdateEvidenceScopeNotApproved");

        var supplied = await read(scope, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        var asOf = time.GetUtcNow();
        if (asOf < started)
            return new(RunStatus.Partial, "The sampling clock moved backward before the supplied evidence was accepted.",
                [], "UpdateEvidenceClockReversed");
        if (expiresAt <= asOf)
            return new(RunStatus.Partial, "The approved scope expired before the supplied evidence was accepted.",
                [], "UpdateEvidenceScopeExpired");

        return InstalledUpdateHistoryEvidence.CreateScopedReport(scope, supplied.InstalledInventory, supplied.History, asOf, startsAt);
    }
}
