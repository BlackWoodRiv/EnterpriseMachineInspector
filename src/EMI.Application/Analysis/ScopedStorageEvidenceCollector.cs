using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

public readonly record struct SuppliedStorageScanInputs(
    SuppliedStorageCapture<SuppliedStorageDisk>? Disks,
    SuppliedStorageCapture<SuppliedStoragePartition>? Partitions,
    SuppliedStorageCapture<SuppliedStorageVolumeLink>? VolumeLinks,
    IReadOnlyList<SuppliedMountCapture>? MountCaptures,
    IReadOnlyList<SuppliedMountLink>? MountLinks,
    IReadOnlyList<SuppliedMountedVolumeType>? VolumeTypes);

/// <summary>Combines supplied storage topology and mount evidence under one immutable approved scan scope.
/// This collector has no default provider or registration and performs no filesystem or native reads itself.</summary>
public sealed class ScopedStorageEvidenceCollector(
    ApprovedStorageTopologyScope? approval,
    DateTimeOffset expiresAt,
    Func<ApprovedStorageTopologyScope, CancellationToken, ValueTask<SuppliedStorageScanInputs>> provider,
    TimeProvider clock) : ICollector
{
    private readonly ApprovedStorageTopologyScope? scopedApproval = Freeze(approval);
    private readonly Func<ApprovedStorageTopologyScope, CancellationToken, ValueTask<SuppliedStorageScanInputs>> read =
        provider ?? throw new ArgumentNullException(nameof(provider));
    private readonly TimeProvider time = clock ?? throw new ArgumentNullException(nameof(clock));

    public CollectorDescriptor Descriptor { get; } = new("04", "Storage");

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (scopedApproval is not { } scope || expiresAt <= time.GetUtcNow())
            return new(RunStatus.Skipped, "An active explicit scope is required for supplied storage evidence.", [],
                "StorageEvidenceScopeNotApproved");

        var supplied = await read(scope, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        var asOf = time.GetUtcNow();
        if (expiresAt <= asOf)
            return new(RunStatus.Partial, "The approved scope expired before the supplied storage evidence was accepted.", [],
                "StorageEvidenceScopeExpired");

        var layout = ApprovedStorageTopologyReport.Project(scope, asOf,
            supplied.Disks, supplied.Partitions, supplied.VolumeLinks);
        var mounts = ApprovedVolumeMountReport.Project(scope.Scope, scope.Snapshot, asOf, scope.Volumes,
            supplied.MountCaptures ?? [], supplied.MountLinks ?? [], supplied.VolumeTypes ?? []);
        return new(layout.Status == RunStatus.Success && mounts.Status == RunStatus.Success ? RunStatus.Success : RunStatus.Partial,
            "Approved supplied disk, partition, volume and mount evidence only. No native storage or path access.",
            Array.AsReadOnly(layout.Observations.Concat(mounts.Observations).ToArray()), layout.ErrorCode ?? mounts.ErrorCode);
    }

    private static ApprovedStorageTopologyScope? Freeze(ApprovedStorageTopologyScope? approval)
    {
        if (approval is null || approval.Scope == Guid.Empty || approval.Snapshot == Guid.Empty ||
            !Valid(approval.Disks) || !Valid(approval.Partitions) || !Valid(approval.Volumes))
            return null;
        return approval with
        {
            Disks = Array.AsReadOnly(approval.Disks.ToArray()),
            Partitions = Array.AsReadOnly(approval.Partitions.ToArray()),
            Volumes = Array.AsReadOnly(approval.Volumes.ToArray())
        };

        static bool Valid(IReadOnlyList<Guid> ids) => ids is { Count: > 0 and <= 64 } &&
            !ids.Contains(Guid.Empty) && ids.Distinct().Count() == ids.Count;
    }
}
