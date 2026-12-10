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

    /// <summary>Isolates two authorized read-only sources. Expected source failures cannot erase the sibling sample.</summary>
    public static ScopedInstalledUpdateCollector FromIndependentSources(Guid scope, DateTimeOffset expiresAt,
        Func<Guid, CancellationToken, ValueTask<InstalledUpdateSample?>> installed,
        Func<Guid, CancellationToken, ValueTask<UpdateHistorySample?>> history,
        TimeProvider clock, DateTimeOffset? startsAt = null)
    {
        ArgumentNullException.ThrowIfNull(installed);
        ArgumentNullException.ThrowIfNull(history);
        ArgumentNullException.ThrowIfNull(clock);
        return new(scope, expiresAt, (_, _) => ValueTask.FromResult(default(SuppliedInstalledUpdateInputs)),
            clock, startsAt) { independent = (installed, history) };
    }

    private (Func<Guid, CancellationToken, ValueTask<InstalledUpdateSample?>> Installed,
        Func<Guid, CancellationToken, ValueTask<UpdateHistorySample?>> History)? independent;

    private async ValueTask<(T? Value, string? Failure)> ReadOne<T>(
        Func<Guid, CancellationToken, ValueTask<T?>> acquire,
        Func<DateTimeOffset, T> denied, CancellationToken token) where T : class
    {
        try { return (await acquire(scope, token).ConfigureAwait(false), null); }
        catch (UnauthorizedAccessException) { return (denied(time.GetUtcNow()), null); }
        catch (NotSupportedException) { return (null, "ProviderUnsupported"); }
        catch (IOException) { return (null, "ProviderUnavailable"); }
    }

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var started = time.GetUtcNow();
        if (scope == Guid.Empty || expiresAt <= started || startsAt > started || startsAt == DateTimeOffset.MinValue)
            return new(RunStatus.Skipped, "An active explicit scope is required for supplied Windows Update evidence.",
                [], "UpdateEvidenceScopeNotApproved");

        SuppliedInstalledUpdateInputs supplied;
        string? installedFailure = null, historyFailure = null;
        var lastCheck = started;
        if (independent is { } sources)
        {
            var inventory = await ReadOne(sources.Installed,
                at => new(scope, UpdateEvidenceCoverage.AccessDenied, []) { ObservedAt = at }, cancellationToken)
                .ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            lastCheck = time.GetUtcNow();
            if (ScopeFailure(lastCheck, started) is { } failure)
                return failure;

            var history = await ReadOne(sources.History,
                at => new(scope, UpdateEvidenceCoverage.AccessDenied, []) { ObservedAt = at }, cancellationToken)
                .ConfigureAwait(false);
            supplied = new(inventory.Value, history.Value);
            installedFailure = inventory.Failure;
            historyFailure = history.Failure;
        }
        else
            supplied = await read(scope, cancellationToken).ConfigureAwait(false);

        cancellationToken.ThrowIfCancellationRequested();
        var asOf = time.GetUtcNow();
        if (ScopeFailure(asOf, lastCheck) is { } completionFailure)
            return completionFailure;

        return InstalledUpdateHistoryEvidence.CreateScopedReport(scope, supplied.InstalledInventory, supplied.History,
            asOf, startsAt, installedFailure, historyFailure);
    }

    private Collection? ScopeFailure(DateTimeOffset sample, DateTimeOffset previous)
    {
        if (sample < previous)
            return new(RunStatus.Partial, "The sampling clock moved backward before the supplied evidence was accepted.",
                [], "UpdateEvidenceClockReversed");
        if (sample >= expiresAt)
            return new(RunStatus.Partial, "The approved scope expired before the supplied evidence was accepted.",
                [], "UpdateEvidenceScopeExpired");
        return null;
    }
}
