using System.Globalization;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

/// <summary>Opt-in module 28 adapter for normalized, independently supplied Hyper-V and WSL metadata.
/// Does not query either provider, execute commands, inspect files, or establish native coverage.</summary>
public sealed class ScopedVirtualizationCollector(ApprovedVirtualizationScope? approval,
    Func<ApprovedVirtualizationScope, CancellationToken, ValueTask<SuppliedVirtualizationSnapshot<SuppliedHyperVInventoryRow>?>>? hyperV,
    Func<ApprovedVirtualizationScope, CancellationToken, ValueTask<SuppliedVirtualizationSnapshot<SuppliedWslInventoryRow>?>>? wsl,
    TimeProvider clock) : ICollector
{
    private const int MaximumRows = 256;
    private static readonly TimeSpan MaximumAge = TimeSpan.FromMinutes(10);
    private const ScopedVirtualizationProviders AllowedProviders =
        ScopedVirtualizationProviders.HyperV | ScopedVirtualizationProviders.Wsl;
    private const string CoverageText = "Supplied virtualization metadata only. No live Hyper-V or WSL coverage is established.";
    private readonly TimeProvider time = clock ?? throw new ArgumentNullException(nameof(clock));

    public CollectorDescriptor Descriptor { get; } = new("28", "Virtualization");

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        DateTimeOffset started = time.GetUtcNow();
        if (approval is not { } allowed || allowed.Scope == Guid.Empty || allowed.Snapshot == Guid.Empty ||
            allowed.StartsAt == default || !WithinWindow(allowed, started) ||
            allowed.Providers == ScopedVirtualizationProviders.None || (allowed.Providers & ~AllowedProviders) != 0)
            return new(RunStatus.Skipped, CoverageText, [], "VirtualizationScopeNotApproved");

        var hyperVSnapshot = await Read(hyperV, ScopedVirtualizationProviders.HyperV);
        var wslSnapshot = await Read(wsl, ScopedVirtualizationProviders.Wsl);
        DateTimeOffset now = time.GetUtcNow();
        if (now < started || !WithinWindow(allowed, now))
            return new(RunStatus.Partial, CoverageText, [], "VirtualizationWindowClosed");

        var observations = new List<Observation>();
        Project(hyperVSnapshot, ScopedVirtualizationProviders.HyperV, "hyperV", row => row.Ordinal,
            (row, entity, source, captured) =>
            {
                AddValue(entity, "vmState", row.State, Enum.IsDefined, value => value.ToString(), source, captured);
                AddValue(entity, "virtualProcessorCount", row.VirtualProcessors, value => value > 0,
                    value => value, source, captured);
                AddValue(entity, "assignedMemoryBytes", row.AssignedMemoryBytes, value => value >= 0,
                    value => value, source, captured, "bytes");
                AddValue(entity, "virtualDiskAssociationCount", row.VirtualDiskAssociations, value => value >= 0,
                    value => value, source, captured);
                AddValue(entity, "virtualNetworkAssociationCount", row.VirtualNetworkAssociations, value => value >= 0,
                    value => value, source, captured);
            });
        Project(wslSnapshot, ScopedVirtualizationProviders.Wsl, "wsl", row => row.Ordinal,
            (row, entity, source, captured) =>
            {
                AddValue(entity, "distributionState", row.State, Enum.IsDefined, value => value.ToString(), source, captured);
                AddValue(entity, "distributionGeneration", row.Generation, Enum.IsDefined, value => (int)value, source, captured);
            });
        cancellationToken.ThrowIfCancellationRequested();
        DateTimeOffset completed = time.GetUtcNow();
        return completed < now || !WithinWindow(allowed, completed)
            ? new(RunStatus.Partial, CoverageText, [], "VirtualizationWindowClosed")
            : new(RunStatus.Partial, CoverageText, observations.AsReadOnly());

        async ValueTask<(SuppliedVirtualizationSnapshot<T>? Snapshot, string? Status, DateTimeOffset ReadAt)> Read<T>(
            Func<ApprovedVirtualizationScope, CancellationToken, ValueTask<SuppliedVirtualizationSnapshot<T>?>>? read,
            ScopedVirtualizationProviders provider) where T : class
        {
            cancellationToken.ThrowIfCancellationRequested();
            if ((allowed.Providers & provider) == 0)
                return (null, "NotApproved", default);
            if (read is null)
                return (null, "NotCollected", default);
            var beforeRead = time.GetUtcNow();
            if (beforeRead < started || !WithinWindow(allowed, beforeRead))
                return (null, "OutsideCaptureWindow", default);
            try
            {
                var result = await read(allowed, cancellationToken).ConfigureAwait(false);
                cancellationToken.ThrowIfCancellationRequested();
                return (result, null, time.GetUtcNow());
            }
            catch (UnauthorizedAccessException)
            {
                cancellationToken.ThrowIfCancellationRequested();
                return (null, "NotAccessible", default);
            }
            catch (Exception exception) when (exception is not OutOfMemoryException &&
                !(exception is OperationCanceledException && cancellationToken.IsCancellationRequested))
            {
                cancellationToken.ThrowIfCancellationRequested();
                return (null, "ProviderFailure", default);
            }
        }

        void Project<T>((SuppliedVirtualizationSnapshot<T>? Snapshot, string? Status, DateTimeOffset ReadAt) result,
            ScopedVirtualizationProviders provider, string providerName, Func<T, int> ordinal,
            Action<T, string, string, DateTimeOffset> projectRow) where T : class
        {
            cancellationToken.ThrowIfCancellationRequested();
            var snapshot = result.Snapshot;
            string entity = "virtualization.supplied." + providerName;
            string source = provider == ScopedVirtualizationProviders.HyperV ? "Supplied Hyper-V metadata" : "Supplied WSL metadata";
            string status = result.Status ?? SnapshotStatus(snapshot, provider, allowed, now, result.ReadAt);
            T[]? rows = null;
            if (status is "Observed" or "Partial")
            {
                var suppliedRows = snapshot!.Rows!;
                if (suppliedRows.Count > MaximumRows)
                    status = "RowLimitExceeded";
                else
                {
                    var bounded = new List<T>();
                    var seen = new HashSet<int>();
                    foreach (T? row in suppliedRows)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        if (bounded.Count == MaximumRows || row is null || ordinal(row) is < 1 or > MaximumRows ||
                            !seen.Add(ordinal(row)))
                        {
                            status = "InvalidEvidence";
                            break;
                        }
                        bounded.Add(row);
                    }
                    if (status != "InvalidEvidence" && bounded.Count == suppliedRows.Count)
                        rows = bounded.OrderBy(ordinal).ToArray();
                    else
                        status = "InvalidEvidence";
                }
            }

            var captured = snapshot is not null &&
                status is "Observed" or "Partial" or "NotCollected" or "NotSupported" or "NotAccessible"
                ? snapshot.CapturedAt : now;
            Observe(entity, "providerCoverage", status, source, captured, "Present", "Inferred");
            Observe(entity, "inventoryCount", status == "Observed" ? rows!.Length : null, source, captured,
                status == "Observed" ? "Present" : status);
            if (rows is not null)
                for (int index = 0; index < rows.Length; index++)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    string reportOrdinal = (index + 1).ToString(CultureInfo.InvariantCulture);
                    projectRow(rows[index], entity + ".row." + reportOrdinal, source, captured);
                }
        }

        void AddValue<T>(string entity, string field, SuppliedVirtualizationValue<T>? fact, Func<T, bool> valid,
            Func<T, object> format, string source, DateTimeOffset captured, string? unit = null) where T : struct
        {
            if (fact is { Coverage: VirtualizationEvidenceCoverage.Observed, Value: { } value } && valid(value))
            {
                Observe(entity, field, format(value), source, captured, "Present", unit: unit);
                return;
            }
            string status = fact switch
            {
                null => "NotCollected",
                { Value: null } unavailable => UnavailableStatus(unavailable.Coverage),
                _ => "InvalidEvidence"
            };
            Observe(entity, field, null, source, captured, status, unit: unit);
        }

        void Observe(string entity, string field, object? value, string source, DateTimeOffset captured, string status,
            string evidence = "Observed", string? unit = null) =>
            observations.Add(new(entity, field, value, source, captured.ToUniversalTime(), Unit: unit, ValueStatus: status,
                EvidenceType: status == "Present" ? evidence : "NotChecked", Classification: DataClassification.Restricted));
    }

    private static bool WithinWindow(ApprovedVirtualizationScope scope, DateTimeOffset instant) =>
        instant >= scope.StartsAt && instant < scope.ExpiresAt;

    private static string SnapshotStatus<T>(SuppliedVirtualizationSnapshot<T>? snapshot, ScopedVirtualizationProviders provider,
        ApprovedVirtualizationScope allowed, DateTimeOffset now, DateTimeOffset readAt) where T : class => snapshot switch
    {
        null => "NotCollected",
        _ when snapshot.Scope != allowed.Scope || snapshot.Snapshot != allowed.Snapshot || snapshot.Provider != provider =>
            "ScopeMismatch",
        _ when !WithinWindow(allowed, snapshot.CapturedAt) || snapshot.CapturedAt > readAt || snapshot.CapturedAt > now ||
            now - snapshot.CapturedAt > MaximumAge => "OutsideCaptureWindow",
        { Coverage: VirtualizationEvidenceCoverage.Observed, Rows: not null } => "Observed",
        { Coverage: VirtualizationEvidenceCoverage.Partial, Rows: not null } => "Partial",
        { Rows: null } => UnavailableStatus(snapshot.Coverage),
        _ => "InvalidEvidence"
    };

    private static string UnavailableStatus(VirtualizationEvidenceCoverage coverage) => coverage switch
    {
        VirtualizationEvidenceCoverage.AccessDenied => "NotAccessible",
        VirtualizationEvidenceCoverage.Unsupported => "NotSupported",
        VirtualizationEvidenceCoverage.NotCollected => "NotCollected",
        _ => "InvalidEvidence"
    };
}
