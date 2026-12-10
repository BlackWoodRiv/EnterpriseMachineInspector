using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

public readonly record struct IisConfigurationCollectionScope(Guid Scope, Guid Snapshot, Guid ServerReference, DateTimeOffset ExpiresAt)
{
    public DateTimeOffset? StartsAt { get; init; }
    public IReadOnlyList<ApprovedIisFolderContext>? ApprovedFolderContext { get; init; }
}
/// <summary>Inert caller-supplied local topology XML. Never a path or a request to load IIS configuration.</summary>
public readonly record struct SuppliedIisInertTopology(string? Xml);

public readonly record struct SuppliedIisConfigurationInputs(
    SuppliedIisObservation<IisInstallationEvidence>? Role,
    SuppliedIisObservation<IisConfigurationSource>? Declaration,
    SuppliedIisObservation<SuppliedIisEffectiveRead>? EffectiveRead)
{
    public SuppliedIisObservation<SuppliedIisInertTopology>? LocalTopology { get; init; }
    public SuppliedIisObservation<SuppliedIisAutoStartDeclaration>? AutoStartDeclaration { get; init; }
    public SuppliedIisObservation<SuppliedIisAutoStartRead>? EffectiveAutoStart { get; init; }
    public SuppliedIisFolderContextSnapshot? FolderContext { get; init; }
}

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

    private readonly IReadOnlyList<ApprovedIisFolderContext>? approvedFolders =
        ApprovedIisFolderContextReport.Freeze(approval.ApprovedFolderContext);

    public CollectorDescriptor Descriptor { get; } = new("11", "IIS");

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var started = time.GetUtcNow();
        if (approval.Scope == Guid.Empty || approval.Snapshot == Guid.Empty || approval.ServerReference == Guid.Empty ||
            approval.ExpiresAt <= started || approval.StartsAt > started || approval.StartsAt == DateTimeOffset.MinValue)
            return new(RunStatus.Skipped, "An active explicit scope is required for supplied IIS configuration evidence.", [],
                "IisConfigurationScopeNotApproved");

        var supplied = await read(approval with { ApprovedFolderContext = approvedFolders }, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        var completed = time.GetUtcNow();
        if (completed < started || approval.ExpiresAt <= completed)
            return new(RunStatus.Partial, "The approved scope expired before the supplied observations were accepted.", [],
                "IisConfigurationScopeExpired");

        var configuration = ApprovedIisConfigurationReport.Project(approval.Scope, approval.Snapshot, approval.ServerReference, completed,
            supplied.Role, supplied.Declaration, supplied.EffectiveRead, approval.StartsAt);
        if (supplied.AutoStartDeclaration is not null || supplied.EffectiveAutoStart is not null)
        {
            bool localEffectiveReadConfirmed = configuration.Observations.Any(item =>
                item is { Field: "observedEffectiveSource", Value: nameof(IisConfigurationSource.Local) });
            var settings = ApprovedIisAutoStartReport.Project(approval, completed,
                supplied.AutoStartDeclaration, supplied.EffectiveAutoStart, localEffectiveReadConfirmed);
            configuration = new(configuration.Status == RunStatus.Success && settings.Status == RunStatus.Success
                    ? RunStatus.Success : RunStatus.Partial,
                configuration.Coverage + " " + settings.Coverage,
                configuration.Observations.Concat(settings.Observations).ToArray(),
                configuration.ErrorCode);
        }
        if (approval.ApprovedFolderContext is not null)
        {
            var context = ApprovedIisFolderContextReport.Project(approval, approvedFolders, supplied.FolderContext,
                completed, cancellationToken);
            configuration = new(RunStatus.Partial, configuration.Coverage + " " + context.Coverage,
                configuration.Observations.Concat(context.Observations).ToArray(), configuration.ErrorCode);
        }
        if (supplied.LocalTopology is not { } topology)
            return configuration;

        var (coverage, parsed) = ProjectTopology(topology, completed);
        var observations = configuration.Observations.Concat(parsed?.Observations ?? []).Append(
            new Observation("iis.inertTopology", "localTopologyCoverage", coverage,
                "Approved supplied inert local IIS topology", completed.ToUniversalTime(),
                EvidenceType: "Inferred", Classification: DataClassification.Restricted)).ToArray();
        return new(configuration.Status == RunStatus.Success && parsed?.Status == RunStatus.Success
                ? RunStatus.Success : RunStatus.Partial,
            configuration.Coverage + " Supplied topology represents declarations only, never effective settings.",
            observations, configuration.ErrorCode);
    }

    private (string Coverage, Collection? Parsed) ProjectTopology(
        SuppliedIisObservation<SuppliedIisInertTopology> topology, DateTimeOffset completed)
    {
        if (topology.Scope != approval.Scope || topology.Snapshot != approval.Snapshot ||
            topology.ServerReference != approval.ServerReference)
            return ("ScopeMismatch", null);
        if (topology.ObservedAt == default || topology.ObservedAt > completed)
            return ("InvalidEvidence", null);
        if (topology.ObservedAt < approval.StartsAt)
            return ("OutsideCaptureWindow", null);

        var projected = ApprovedIisTopologyFixture.Project(approval.Scope, topology.Scope, topology.Evidence.Xml,
            topology.ObservedAt);
        return (projected.ErrorCode ?? (projected.Status == RunStatus.Success ? "Declared" : "PartialDeclaration"),
            projected);
    }
}
