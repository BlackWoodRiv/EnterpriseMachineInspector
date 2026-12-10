using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

public sealed record ApprovedSuppliedHardwareScope(Guid Scope, Guid Snapshot, DateTimeOffset StartsAt, DateTimeOffset ExpiresAt,
    IReadOnlyList<ApprovedDisplayPair> Displays, IReadOnlyList<Guid> Batteries, IReadOnlyList<Guid> Drives,
    bool IncludeCpuAndDimm = false, bool IncludeTpmCapabilities = false);

public readonly record struct SuppliedHardwareScanInputs(
    IReadOnlyList<SuppliedGraphicsMemory>? Memory = null,
    IReadOnlyList<SuppliedDisplayMode>? Modes = null,
    IReadOnlyList<SuppliedBatterySample>? BatterySamples = null,
    IReadOnlyList<SuppliedHardwareDrive>? DriveKinds = null,
    IReadOnlyList<SuppliedDriveTemperature>? DriveTemperatures = null,
    SuppliedCpuInventory? Cpu = null, SuppliedDimmInventory? Dimms = null, SuppliedTpmCapabilities? Tpm = null);

/// <summary>Reports already supplied hardware samples with an explicit scope. Not registered by default and does not access devices.</summary>
public sealed class ScopedHardwareEvidenceCollector(ApprovedSuppliedHardwareScope? approval,
    Func<ApprovedSuppliedHardwareScope, CancellationToken, ValueTask<SuppliedHardwareScanInputs>> provider,
    TimeProvider clock) : ICollector
{
    private readonly ApprovedSuppliedHardwareScope? scope = Freeze(approval);
    private readonly Func<ApprovedSuppliedHardwareScope, CancellationToken, ValueTask<SuppliedHardwareScanInputs>> read =
        provider ?? throw new ArgumentNullException(nameof(provider));
    private readonly TimeProvider time = clock ?? throw new ArgumentNullException(nameof(clock));

    public CollectorDescriptor Descriptor { get; } = new("03", "Hardware");

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var started = time.GetUtcNow();
        if (scope is not { } approved || started < approved.StartsAt || started >= approved.ExpiresAt)
            return new(RunStatus.Skipped, "An active explicit scope is required for supplied hardware samples.",
                [], "HardwareEvidenceScopeNotApproved");

        var supplied = await read(approved, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        var asOf = time.GetUtcNow();
        if (asOf < started || asOf >= approved.ExpiresAt)
            return new(RunStatus.Partial, "The hardware evidence window closed before the supplied samples were accepted.",
                [], "HardwareEvidenceWindowClosed");

        var observations = new List<Observation>();
        if (approved.Displays.Count != 0)
            Add("graphics", HardwareDisplayEvidenceReport.Project(approved.Scope, approved.Snapshot, asOf,
                approved.Displays, supplied.Memory ?? [], supplied.Modes ?? [], approved.StartsAt));
        if (approved.Batteries.Count != 0)
            Add("battery", HardwareBatteryEvidenceReport.Project(approved.Scope, approved.Snapshot, asOf,
                approved.Batteries, supplied.BatterySamples ?? [], approved.StartsAt));
        if (approved.Drives.Count != 0)
            Add("drives", HardwareDriveEvidenceReport.Project(approved.Scope, approved.StartsAt, asOf,
                approved.Drives, supplied.DriveKinds ?? [], supplied.DriveTemperatures ?? []));

        if (approved.IncludeTpmCapabilities)
            Add("tpm", HardwareTpmEvidenceReport.Project(approved.Scope, approved.Snapshot, approved.StartsAt, asOf,
                supplied.Tpm));

        if (approved.IncludeCpuAndDimm)
        {
            var cpu = supplied.Cpu;
            if (cpu is null)
                Add("cpu", new(RunStatus.Partial, "CPU source was not supplied.", []));
            else if (!Matches(cpu.Scope, cpu.Snapshot, cpu.CapturedAt))
                Add("cpu", new(RunStatus.Partial, "CPU scope or capture did not match.", [], "CpuEvidenceScopeOrCapture"));
            else
                Add("cpu", HardwareCpuEvidenceReport.Project(cpu.SocketCoverage, cpu.Sockets,
                    cpu.CacheCoverage, cpu.Caches, cpu.Clocks, cpu.CapturedAt, approved.StartsAt));
            var dimms = supplied.Dimms;
            if (dimms is not null && !Matches(dimms.Scope, dimms.Snapshot, dimms.CapturedAt))
                Add("dimms", new(RunStatus.Partial, "DIMM scope or capture did not match.", [], "DimmEvidenceScopeOrCapture"));
            else
                Add("dimms", HardwareDimmEvidenceReport.Project(dimms, dimms?.CapturedAt ?? asOf));
        }

        return new(RunStatus.Partial,
            "Approved supplied hardware samples only. Other hardware and native sources were not checked.",
            observations.AsReadOnly());

        bool Matches(Guid capturedScope, Guid capturedSnapshot, DateTimeOffset capturedAt) =>
            capturedScope == approved.Scope && capturedSnapshot == approved.Snapshot &&
                capturedAt >= approved.StartsAt && capturedAt <= asOf;

        void Add(string group, Collection report)
        {
            observations.Add(new("hardware.approvedCoverage", group, report.Status.ToString(),
                "Supplied hardware source coverage", asOf, EvidenceType: "Inferred", Classification: DataClassification.Restricted));
            observations.AddRange(report.Observations);
        }
    }

    private static ApprovedSuppliedHardwareScope? Freeze(ApprovedSuppliedHardwareScope? scope)
    {
        if (scope is null || scope.Scope == Guid.Empty || scope.Snapshot == Guid.Empty || scope.StartsAt == default ||
            scope.ExpiresAt <= scope.StartsAt || scope.Displays is not { Count: <= 32 } || !Valid(scope.Batteries, 16) ||
            !Valid(scope.Drives, 64) || scope.Displays.Any(pair => pair.Adapter == Guid.Empty || pair.Display == Guid.Empty) ||
            scope.Displays.Distinct().Count() != scope.Displays.Count ||
            !scope.IncludeCpuAndDimm && !scope.IncludeTpmCapabilities && scope.Displays.Count + scope.Batteries.Count + scope.Drives.Count == 0)
            return null;

        return scope with
        {
            Displays = Array.AsReadOnly(scope.Displays.ToArray()),
            Batteries = Array.AsReadOnly(scope.Batteries.ToArray()),
            Drives = Array.AsReadOnly(scope.Drives.ToArray())
        };

        static bool Valid(IReadOnlyList<Guid> ids, int max) => ids is not null && ids.Count <= max &&
            !ids.Contains(Guid.Empty) && ids.Distinct().Count() == ids.Count;
    }
}
