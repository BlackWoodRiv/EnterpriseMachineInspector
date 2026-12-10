using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

public sealed record ApprovedContainerInventoryScope(Guid Scope, Guid Snapshot, LocalContainerEngine Engine,
    DateTimeOffset StartsAt, DateTimeOffset ExpiresAt);

/// <summary>One already supplied local evidence source, not a connection or a request to discover an engine.</summary>
public sealed record SuppliedContainerCapture<T>(Guid Scope, Guid Snapshot, LocalContainerEngine Engine,
    DateTimeOffset CapturedAt, T Evidence);

public enum ContainerInventoryCoverage { NotCollected, Unsupported, AccessDenied, Observed }
public enum ScopedContainerState { Running, Stopped, Paused, Unknown }
public enum ScopedContainerLogging { Unknown, File, System, Disabled, Other }

public readonly record struct SuppliedContainerState(Guid Reference, ScopedContainerState State);
public sealed record SuppliedContainerInventory(ContainerInventoryCoverage Coverage, IReadOnlyList<SuppliedContainerState> Rows);
public readonly record struct SuppliedContainerMetadata(Guid Reference, int? CpuLimitMillicores, long? MemoryLimitBytes,
    ScopedContainerLogging Logging);
public sealed record SuppliedContainerMetadataInventory(ContainerInventoryCoverage Coverage,
    IReadOnlyList<SuppliedContainerMetadata> Rows);

public sealed record SuppliedContainerInputs(
    SuppliedContainerCapture<EngineVersionEvidence>? EngineVersion = null,
    SuppliedContainerCapture<EngineDaemonAccess>? Daemon = null,
    SuppliedContainerCapture<SuppliedContainerInventory>? Containers = null,
    SuppliedContainerCapture<SuppliedContainerMetadataInventory>? Metadata = null);

/// <summary>Standard module 29 adapter for explicitly injected aggregate evidence. No native or network provider is registered.</summary>
public sealed class ScopedContainerInventoryCollector(ApprovedContainerInventoryScope? approval,
    Func<ApprovedContainerInventoryScope, CancellationToken, ValueTask<SuppliedContainerInputs>> provider,
    TimeProvider clock) : ICollector
{
    internal const int MaximumRows = 256;
    private const int MaximumCpuLimit = 1024 * 1000;
    private const long MaximumMemoryLimit = 1L << 50;
    private const string Entity = "container.approved";
    private const string Summary = "Explicitly supplied local container metadata only; no engine invocation, endpoint or workload access.";
    private readonly Func<ApprovedContainerInventoryScope, CancellationToken, ValueTask<SuppliedContainerInputs>> read =
        provider ?? throw new ArgumentNullException(nameof(provider));
    private readonly TimeProvider time = clock ?? throw new ArgumentNullException(nameof(clock));

    public CollectorDescriptor Descriptor { get; } = new("29", "Containers");

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var started = time.GetUtcNow();
        if (approval is not { } allowed || allowed.Scope == Guid.Empty || allowed.Snapshot == Guid.Empty ||
            allowed.StartsAt == default || !Enum.IsDefined(allowed.Engine) || started < allowed.StartsAt || started >= allowed.ExpiresAt)
            return new(RunStatus.Skipped, Summary, [], "ContainerEvidenceScopeNotApproved");
        var supplied = await read(allowed, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        var asOf = time.GetUtcNow();
        if (asOf < started || asOf >= allowed.ExpiresAt)
            return new(RunStatus.Partial, Summary, [], "ContainerEvidenceWindowClosed");

        if (supplied is null)
            return new(RunStatus.Partial, Summary, [], "ContainerEvidenceNotCollected");

        var rows = new List<Observation>();
        var trustedInventory = new HashSet<Guid>();

        string? Reject<T>(SuppliedContainerCapture<T>? capture)
        {
            if (capture is null) return "NotCollected";
            if (capture.Scope != allowed.Scope || capture.Snapshot != allowed.Snapshot || capture.Engine != allowed.Engine)
                return "ScopeMismatch";
            return capture.CapturedAt < allowed.StartsAt || capture.CapturedAt > asOf ? "OutsideCaptureWindow" : null;
        }

        string? RejectRows<T>(ContainerInventoryCoverage coverage, IReadOnlyList<T>? data)
        {
            if (!Enum.IsDefined(coverage) || data is null ||
                (coverage != ContainerInventoryCoverage.Observed && data.Count != 0))
                return "InvalidEvidence";
            if (data.Count > MaximumRows) return "OutsideSourceBudget";
            return coverage == ContainerInventoryCoverage.Observed ? null : coverage.ToString();
        }

        void Add(string field, object value, DateTimeOffset at, string source, string entity = Entity, string? unit = null) =>
            rows.Add(new(entity, field, value, source, at.ToUniversalTime(), unit,
                EvidenceType: "Inferred", Classification: DataClassification.Restricted));

        var version = supplied.EngineVersion;
        string? versionGap = Reject(version);
        if (versionGap is null)
        {
            try
            {
                var value = LocalContainerEngineEvidence.Summarize(new(allowed.Scope, allowed.Engine), version!.Evidence);
                versionGap = version.Evidence is null ? "InvalidEvidence" : value.VersionCoverage.ToString();
                if (value.ObservedVersion is { } observed)
                    Add("observedEngineVersion", observed.ToString(), version.CapturedAt, "Supplied engine version");
            }
            catch (ArgumentException) { versionGap = "InvalidEvidence"; }
        }
        Add("engineVersionCoverage", versionGap, versionGap == "Observed" ? version!.CapturedAt : asOf, "Supplied engine version");

        var daemon = supplied.Daemon;
        string? daemonGap = Reject(daemon);
        bool hasDaemon = daemonGap is null && Enum.IsDefined(daemon!.Evidence);
        Add("daemonAccessCoverage", daemonGap ?? (hasDaemon ? daemon!.Evidence.ToString() : "InvalidEvidence"),
            hasDaemon ? daemon!.CapturedAt : asOf, "Independent supplied daemon access");

        const string inventorySource = "Supplied scoped container state inventory";
        var inventory = supplied.Containers;
        string? inventoryGap = Reject(inventory);
        if (inventoryGap is null)
            inventoryGap = inventory!.Evidence is { } evidence ? RejectRows(evidence.Coverage, evidence.Rows) : "InvalidEvidence";
        var states = inventoryGap is null ? inventory!.Evidence.Rows.Take(MaximumRows + 1).ToArray() : [];
        if (inventoryGap is null && states.Length > MaximumRows) inventoryGap = "OutsideSourceBudget";
        if (inventoryGap is null)
        {
            int rejected = states.Count(s => s.Reference == Guid.Empty);
            foreach (var group in states.Where(s => s.Reference != Guid.Empty).GroupBy(s => s.Reference).OrderBy(g => g.Key))
            {
                cancellationToken.ThrowIfCancellationRequested();
                var unique = group.Select(x => x.State).Distinct().Take(2).ToArray();
                if (unique.Length != 1 || !Enum.IsDefined(unique[0]))
                {
                    rejected += group.Count();
                    continue;
                }
                trustedInventory.Add(group.Key);
                Add("containerState", unique[0].ToString(), inventory!.CapturedAt, inventorySource,
                    FormattableString.Invariant($"container.reportMember.{trustedInventory.Count}"));
            }
            if (trustedInventory.Count > 0 || rejected == 0)
                Add("observedContainerCount", trustedInventory.Count, inventory!.CapturedAt, inventorySource, unit: "count");
            Add("invalidOrConflictingContainerRows", rejected, inventory!.CapturedAt, inventorySource, unit: "count");
            inventoryGap = rejected > 0 ? "PartialEvidence" : states.Length == 0 ? "ObservedEmpty" : "Observed";
        }
        Add("containerInventoryCoverage", inventoryGap, asOf, inventorySource);

        const string metadataSource = "Supplied aggregate container resource and logging metadata";
        var metadata = supplied.Metadata;
        string? metadataGap = Reject(metadata);
        if (metadataGap is null)
            metadataGap = metadata!.Evidence is { } evidence ? RejectRows(evidence.Coverage, evidence.Rows) : "InvalidEvidence";
        var samples = metadataGap is null ? metadata!.Evidence.Rows.Take(MaximumRows + 1).ToArray() : [];
        if (metadataGap is null && samples.Length > MaximumRows) metadataGap = "OutsideSourceBudget";
        if (metadataGap is null)
        {
            int bad = 0, cpu = 0, memory = 0, matched = 0, valid = 0;
            var logging = new Dictionary<ScopedContainerLogging, int>();
            foreach (var group in samples.GroupBy(row => row.Reference))
            {
                cancellationToken.ThrowIfCancellationRequested();
                var candidate = group.Distinct().Take(2).ToArray();
                if (group.Key == Guid.Empty || candidate.Length != 1)
                {
                    bad += group.Count();
                    continue;
                }
                var item = candidate[0];
                if (item.CpuLimitMillicores is < 1 or > MaximumCpuLimit ||
                    item.MemoryLimitBytes is < 1 or > MaximumMemoryLimit || !Enum.IsDefined(item.Logging))
                {
                    bad += group.Count();
                    continue;
                }
                valid++;
                if (item.CpuLimitMillicores.HasValue) cpu++;
                if (item.MemoryLimitBytes.HasValue) memory++;
                if (trustedInventory.Contains(group.Key)) matched++;
                logging[item.Logging] = logging.GetValueOrDefault(item.Logging) + 1;
            }
            if (valid > 0 || bad == 0)
            {
                Add("observedMetadataCount", valid, metadata!.CapturedAt, metadataSource, unit: "count");
                Add("cpuLimitEvidenceCount", cpu, metadata.CapturedAt, metadataSource, unit: "count");
                Add("memoryLimitEvidenceCount", memory, metadata.CapturedAt, metadataSource, unit: "count");
                if (inventoryGap == "Observed" || inventoryGap == "ObservedEmpty" || trustedInventory.Count > 0)
                    Add("inventoryMatchedMetadataCount", matched, metadata.CapturedAt, metadataSource, unit: "count");
            }
            foreach (var kind in logging.OrderBy(entry => entry.Key))
                Add("logging" + kind.Key + "Count", kind.Value, metadata!.CapturedAt, metadataSource, unit: "count");
            Add("invalidOrConflictingMetadataRows", bad, metadata!.CapturedAt, metadataSource, unit: "count");
            metadataGap = bad > 0 ? "PartialEvidence" : samples.Length == 0 ? "ObservedEmpty" : "Observed";
        }
        Add("containerMetadataCoverage", metadataGap, asOf, metadataSource);
        return new(RunStatus.Partial, Summary, rows.AsReadOnly());
    }
}
