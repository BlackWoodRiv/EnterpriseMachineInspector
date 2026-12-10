using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

[Flags]
public enum ApprovedStorageExtraSources { None = 0, VolumePosture = 1, Activity = 2 }

public sealed record SuppliedStoragePostureInputs(
    IReadOnlyList<SuppliedVolumePostureEvidence<SuppliedVolumeFileSystem>>? FileSystems,
    IReadOnlyList<SuppliedVolumePostureEvidence<SuppliedVolumeOnlineState>>? Online,
    IReadOnlyList<SuppliedVolumePostureEvidence<SuppliedBitLockerPosture>>? BitLocker);
public sealed record SuppliedStorageActivityInputs(
    IReadOnlyList<SuppliedStoragePerformanceEvidence>? Performance,
    IReadOnlyList<SuppliedStorageSnapshotCapture>? SnapshotCaptures,
    IReadOnlyList<SuppliedExistingStorageSnapshot>? ExistingSnapshots);

public readonly record struct SuppliedStorageScanInputs(
    SuppliedStorageCapture<SuppliedStorageDisk>? Disks,
    SuppliedStorageCapture<SuppliedStoragePartition>? Partitions,
    SuppliedStorageCapture<SuppliedStorageVolumeLink>? VolumeLinks,
    IReadOnlyList<SuppliedMountCapture>? MountCaptures,
    IReadOnlyList<SuppliedMountLink>? MountLinks,
    IReadOnlyList<SuppliedMountedVolumeType>? VolumeTypes,
    SuppliedStoragePostureInputs? Posture = null, SuppliedStorageActivityInputs? Activity = null);

/// <summary>Combines supplied storage topology, mount and opt-in supplemental evidence under one immutable approved scan scope.
/// This collector has no default provider or registration and performs no filesystem or native reads itself.</summary>
public sealed class ScopedStorageEvidenceCollector(
    ApprovedStorageTopologyScope? approval,
    DateTimeOffset expiresAt,
    Func<ApprovedStorageTopologyScope, CancellationToken, ValueTask<SuppliedStorageScanInputs>> provider,
    TimeProvider clock, ApprovedStorageExtraSources additional = ApprovedStorageExtraSources.None) : ICollector
{
    private const ApprovedStorageExtraSources SupportedAdditional =
        ApprovedStorageExtraSources.VolumePosture | ApprovedStorageExtraSources.Activity;
    private readonly ApprovedStorageTopologyScope? scopedApproval = Freeze(approval);
    private readonly Func<ApprovedStorageTopologyScope, CancellationToken, ValueTask<SuppliedStorageScanInputs>> read =
        provider ?? throw new ArgumentNullException(nameof(provider));
    private readonly TimeProvider time = clock ?? throw new ArgumentNullException(nameof(clock));

    public CollectorDescriptor Descriptor { get; } = new("04", "Storage");

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (scopedApproval is not { } scope || expiresAt <= time.GetUtcNow() || (additional & ~SupportedAdditional) != 0)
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
        bool complete = layout.Status == RunStatus.Success && mounts.Status == RunStatus.Success;
        string? error = layout.ErrorCode ?? mounts.ErrorCode;
        var rows = new List<Observation>(layout.Observations.Concat(mounts.Observations));
        if ((additional & ApprovedStorageExtraSources.VolumePosture) != 0)
            Add("posture", ApprovedVolumeProtectionReport.Project(scope.Scope, scope.Snapshot, asOf, scope.Volumes,
                supplied.Posture?.FileSystems ?? [], supplied.Posture?.Online ?? [], supplied.Posture?.BitLocker ?? []));
        if ((additional & ApprovedStorageExtraSources.Activity) != 0)
            Add("activity", ApprovedStorageActivityReport.Project(scope.Scope, scope.Snapshot, asOf, scope.Volumes,
                supplied.Activity?.Performance ?? [], supplied.Activity?.SnapshotCaptures ?? [], supplied.Activity?.ExistingSnapshots ?? []));

        return new(complete ? RunStatus.Success : RunStatus.Partial, additional == ApprovedStorageExtraSources.None
            ? "Approved supplied disk, partition, volume and mount evidence only. No native storage or path access."
            : "Approved supplied storage evidence only. No native storage, disk, snapshot or configuration operations.",
            rows.AsReadOnly(), error);

        void Add(string group, Collection report)
        {
            complete &= report.Status == RunStatus.Success;
            error ??= report.ErrorCode;
            rows.Add(new("storage.approvedCoverage", group, report.Status.ToString(),
                "Supplied storage source coverage", asOf, EvidenceType: "Inferred", Classification: DataClassification.Restricted));
            rows.AddRange(report.Observations);
        }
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
