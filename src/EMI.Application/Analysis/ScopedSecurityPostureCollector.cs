using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

[Flags]
public enum ScopedSecurityChannels
{
    None = 0,
    ProviderState = 1,
    EngineVersion = 2,
    SignatureTiming = 4,
    Tpm = 8,
    BitLocker = 16,
    Vbs = 32,
    LocalPolicy = 64,
    Provider = ProviderState | EngineVersion | SignatureTiming,
    All = Provider | Tpm | BitLocker | Vbs | LocalPolicy
}

public enum ScopedSecurityProvider { Unspecified, Defender, OtherSupported }
public enum ScopedSecurityReadStatus { Unspecified, Observed, AccessDenied, Unsupported, Unknown }
public enum ScopedSecurityProviderState { Unspecified, Active, Inactive, Degraded }

public readonly record struct ScopedSecurityEngineVersion(ushort Major, ushort Minor, ushort Build, ushort Revision);
public sealed record ApprovedScopedSecurityPosture(Guid Scope, Guid Snapshot, DateTimeOffset StartsAt,
    DateTimeOffset ExpiresAt, ScopedSecurityChannels Channels, ScopedSecurityProvider? Provider = null);

/// <summary>Normalized evidence for one explicitly approved channel. Keys bind evidence internally, never for export.</summary>
public sealed record ScopedSecuritySample<T>(Guid Scope, Guid Snapshot, DateTimeOffset CapturedAt,
    ScopedSecurityChannels Channel, ScopedSecurityReadStatus Status, T? Value = null,
    ScopedSecurityProvider? Provider = null) where T : struct;

public sealed record ScopedSecurityInputs(
    ScopedSecuritySample<ScopedSecurityProviderState>? ProviderState = null,
    ScopedSecuritySample<ScopedSecurityEngineVersion>? EngineVersion = null,
    ScopedSecuritySample<DateTimeOffset>? SignatureUpdatedAt = null,
    ScopedSecuritySample<bool>? TpmPresent = null,
    ScopedSecuritySample<bool>? BitLockerProtection = null,
    ScopedSecuritySample<bool>? VbsRunning = null,
    ScopedSecuritySample<bool>? PolicyRequiresRealtimeProtection = null);

/// <summary>An opt-in scanner adapter for synthetic or otherwise pre-supplied normalized data only.</summary>
public sealed class ScopedSecurityPostureCollector(ApprovedScopedSecurityPosture? approval,
    Func<ApprovedScopedSecurityPosture, CancellationToken, ValueTask<ScopedSecurityInputs>> suppliedEvidence,
    TimeProvider clock) : ICollector
{
    private readonly Func<ApprovedScopedSecurityPosture, CancellationToken, ValueTask<ScopedSecurityInputs>> read =
        suppliedEvidence ?? throw new ArgumentNullException(nameof(suppliedEvidence));
    private readonly TimeProvider time = clock ?? throw new ArgumentNullException(nameof(clock));

    public CollectorDescriptor Descriptor { get; } = new("22", "Security posture");

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        DateTimeOffset started = time.GetUtcNow();
        if (approval is null || approval.Scope == Guid.Empty || approval.Snapshot == Guid.Empty ||
            approval.StartsAt == default || approval.ExpiresAt <= approval.StartsAt ||
            started < approval.StartsAt || started >= approval.ExpiresAt ||
            approval.Channels == ScopedSecurityChannels.None || (approval.Channels & ~ScopedSecurityChannels.All) != 0 ||
            !ProviderMatchesChannels(approval))
            return new(RunStatus.Skipped, ScopedSecurityPostureReport.Guidance, [], "SecurityPostureScopeNotApproved");

        var supplied = await read(approval, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        DateTimeOffset acceptedAt = time.GetUtcNow();
        if (acceptedAt < started || acceptedAt >= approval.ExpiresAt)
            return new(RunStatus.Partial, ScopedSecurityPostureReport.Guidance, [], "SecurityPostureWindowClosed");

        var result = ScopedSecurityPostureReport.Project(approval, supplied, acceptedAt);
        cancellationToken.ThrowIfCancellationRequested();
        DateTimeOffset finished = time.GetUtcNow();
        return finished < acceptedAt || finished >= approval.ExpiresAt
            ? new(RunStatus.Partial, ScopedSecurityPostureReport.Guidance, [], "SecurityPostureWindowClosed")
            : result;
    }

    private static bool ProviderMatchesChannels(ApprovedScopedSecurityPosture scope) =>
        (scope.Channels & ScopedSecurityChannels.Provider) != 0
            ? scope.Provider is ScopedSecurityProvider.Defender or ScopedSecurityProvider.OtherSupported
            : scope.Provider is null;
}
