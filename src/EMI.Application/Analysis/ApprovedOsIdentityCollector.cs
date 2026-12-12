using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

/// <summary>Opt-in local OS identity composition. Ordinary OS inventory is retained independently.</summary>
public sealed class ApprovedOsIdentityCollector(
    ICollector baseline, ICollector licensing,
    Func<CancellationToken, (bool? Joined, string Status)> readDomain,
    ApprovedSuppliedOsScope approval, WindowsClientChannel declaredChannel, TimeProvider clock) : ICollector
{
    public CollectorDescriptor Descriptor => baseline.Descriptor;

    public async Task<Collection> CollectAsync(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var os = await baseline.CollectAsync(token).ConfigureAwait(false);
        if (os.Status is not (RunStatus.Success or RunStatus.Partial))
            return os;

        var collector = new ScopedOsEvidenceCollector(approval, Supply, clock);
        var scoped = await collector.CollectAsync(token).ConfigureAwait(false);
        token.ThrowIfCancellationRequested();
        return new(RunStatus.Partial,
            os.Coverage + " Approved local domain flag, product activation metadata and dated GA lifecycle assessment. " +
            "Servicing channel is operator-declared; cloud join and entitlement are not established.",
            [.. os.Observations, .. scoped.Observations], scoped.ErrorCode ?? os.ErrorCode);

        async ValueTask<SuppliedOsScanInputs> Supply(ApprovedSuppliedOsScope scope, CancellationToken cancellation)
        {
            cancellation.ThrowIfCancellationRequested();
            var channelAt = clock.GetUtcNow();
            var servicing = new SuppliedOsServicingSnapshot(scope.Snapshot,
                new(scope.Scope, os, declaredChannel, channelAt));
            SuppliedDeviceJoinFlag? domain = null;
            SuppliedOsActivationSnapshot? activation = null;
            if (scope.IncludeDeviceJoin && Active())
            {
                var (joined, status) = readDomain(cancellation);
                var captured = clock.GetUtcNow();
                cancellation.ThrowIfCancellationRequested();
                var coverage = status switch
                {
                    "Present" when joined.HasValue => DeviceJoinCoverage.Observed,
                    "NotAccessible" => DeviceJoinCoverage.AccessDenied,
                    "NotSupported" => DeviceJoinCoverage.Unsupported,
                    _ => DeviceJoinCoverage.NotCollected
                };
                domain = new(scope.Scope, scope.Snapshot, captured, coverage,
                    coverage == DeviceJoinCoverage.Observed ? joined : null);
            }

            if (scope.IncludeActivation && Active())
            {
                Collection result;
                try { result = await licensing.CollectAsync(cancellation).ConfigureAwait(false); }
                catch (UnauthorizedAccessException) { result = new(RunStatus.AccessDenied, "Read denied.", []); }
                catch (Exception ex) when (ex is IOException or NotSupportedException)
                { result = new(RunStatus.NotSupported, "Provider unavailable.", []); }
                cancellation.ThrowIfCancellationRequested();
                activation = new(scope.Scope, scope.Snapshot, clock.GetUtcNow(), result);
            }

            return new(DomainJoin: domain, Servicing: servicing, Activation: activation);

            bool Active()
            {
                var now = clock.GetUtcNow();
                return now >= scope.StartsAt && now < scope.ExpiresAt;
            }
        }
    }
}
