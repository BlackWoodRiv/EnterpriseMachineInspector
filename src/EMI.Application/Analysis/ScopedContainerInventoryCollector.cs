using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

public sealed record ApprovedContainerInventoryScope(Guid Scope, Guid Snapshot, LocalContainerEngine Engine,
    DateTimeOffset StartsAt, DateTimeOffset ExpiresAt)
{
    public IReadOnlyList<Guid>? ApprovedLoggingMembers { get; init; }
    public bool ApproveAggregateTopology { get; init; }
}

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

public enum ScopedLoggingDeclarationKind { Unknown, ExplicitOverride, InheritedDefault }
public readonly record struct SuppliedContainerLoggingDeclaration(Guid Reference, ContainerInventoryCoverage Coverage,
    ScopedContainerLogging? Category)
{
    public ScopedLoggingDeclarationKind DeclarationKind { get; init; }
}
public sealed record SuppliedContainerLoggingInventory(ContainerInventoryCoverage Coverage,
    IReadOnlyList<SuppliedContainerLoggingDeclaration> Rows);

/// <summary>Bounded categorical counts only; no mount paths, addresses or port numbers.</summary>
public sealed record SuppliedContainerTopologyCounts(ContainerInventoryCoverage Coverage,
    int? First = null, int? Second = null, int? Other = null);

public sealed record SuppliedContainerInputs(
    SuppliedContainerCapture<EngineVersionEvidence>? EngineVersion = null,
    SuppliedContainerCapture<EngineDaemonAccess>? Daemon = null,
    SuppliedContainerCapture<SuppliedContainerInventory>? Containers = null,
    SuppliedContainerCapture<SuppliedContainerMetadataInventory>? Metadata = null,
    SuppliedContainerCapture<ScopedContainerLogging>? EngineDefaultLogging = null,
    SuppliedContainerCapture<SuppliedContainerLoggingInventory>? MemberLogging = null)
{
    public SuppliedContainerCapture<SuppliedContainerTopologyCounts>? MountCounts { get; init; }
    public SuppliedContainerCapture<SuppliedContainerTopologyCounts>? BindingCounts { get; init; }
}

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
    private readonly ApprovedContainerInventoryScope? frozenApproval = Freeze(approval);
    private readonly Func<ApprovedContainerInventoryScope, CancellationToken, ValueTask<SuppliedContainerInputs>> read =
        provider ?? throw new ArgumentNullException(nameof(provider));
    private readonly TimeProvider time = clock ?? throw new ArgumentNullException(nameof(clock));

    public CollectorDescriptor Descriptor { get; } = new("29", "Containers");

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var started = time.GetUtcNow();
        if (frozenApproval is not { } allowed || allowed.Scope == Guid.Empty || allowed.Snapshot == Guid.Empty ||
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
        else if (inventoryGap is null && states.Length != inventory!.Evidence.Rows.Count)
            inventoryGap = "InvalidEvidence";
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
        else if (metadataGap is null && samples.Length != metadata!.Evidence.Rows.Count)
            metadataGap = "InvalidEvidence";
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

        if (allowed.ApprovedLoggingMembers is { } approvedMembers)
        {
            const string loggingSource = "Explicitly approved supplied per-container logging categories";
            var defaultCapture = supplied.EngineDefaultLogging;
            string? defaultGap = Reject(defaultCapture);
            if (defaultGap is null && (!Enum.IsDefined(defaultCapture!.Evidence) ||
                defaultCapture.Evidence == ScopedContainerLogging.Unknown))
                defaultGap = "InvalidEvidence";
            ScopedContainerLogging? defaultCategory = defaultGap is null ? defaultCapture!.Evidence : null;
            Add("approvedDefaultLoggingCoverage", defaultGap ?? "Observed", asOf, loggingSource);
            if (defaultCategory.HasValue)
                Add("approvedDefaultLoggingCategory", defaultCategory.Value.ToString(), defaultCapture!.CapturedAt, loggingSource);

            var memberCapture = supplied.MemberLogging;
            string? memberGap = Reject(memberCapture);
            if (memberGap is null)
                memberGap = memberCapture!.Evidence is { } evidence ? RejectRows(evidence.Coverage, evidence.Rows) : "InvalidEvidence";
            var members = memberGap is null ? memberCapture!.Evidence.Rows.Take(MaximumRows + 1).ToArray() : [];
            if (memberGap is null && members.Length != memberCapture!.Evidence.Rows.Count)
                memberGap = "InvalidEvidence";
            if (members.Length > MaximumRows) memberGap = "OutsideSourceBudget";
            if (memberGap is null)
            {
                var approvedSet = approvedMembers.ToHashSet();
                int rejected = members.Count(row => !approvedSet.Contains(row.Reference));
                int observed = 0, sameCategory = 0, differentCategory = 0, denied = 0,
                    unsupported = 0, notCollected = 0, ambiguous = 0, unmatched = 0;
                int explicitOverrides = 0, inherited = 0, unresolvedDeclarations = 0, contradictoryDeclarations = 0;
                int outsideInventoryWindow = 0, outsideDefaultWindow = 0;
                bool comparableInventory = inventory is not null &&
                    (inventory.CapturedAt - memberCapture!.CapturedAt).Duration() <= TimeSpan.FromMinutes(10);
                bool comparableDefault = defaultCategory.HasValue &&
                    (defaultCapture!.CapturedAt - memberCapture!.CapturedAt).Duration() <= TimeSpan.FromMinutes(10);
                foreach (var member in approvedMembers)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var claims = members.Where(row => row.Reference == member).Distinct().Take(2).ToArray();
                    if (claims.Length == 0) { notCollected++; continue; }
                    if (claims.Length != 1) { ambiguous++; continue; }
                    var claim = claims[0];
                    if (!Enum.IsDefined(claim.DeclarationKind) ||
                        claim.Coverage != ContainerInventoryCoverage.Observed && claim.DeclarationKind != ScopedLoggingDeclarationKind.Unknown)
                    { ambiguous++; continue; }
                    switch (claim)
                    {
                        case { Coverage: ContainerInventoryCoverage.AccessDenied, Category: null }: denied++; break;
                        case { Coverage: ContainerInventoryCoverage.Unsupported, Category: null }: unsupported++; break;
                        case { Coverage: ContainerInventoryCoverage.NotCollected, Category: null }: notCollected++; break;
                        case { Coverage: ContainerInventoryCoverage.Observed, Category: { } category }
                            when Enum.IsDefined(category) && category != ScopedContainerLogging.Unknown:
                            observed++;
                            if (!trustedInventory.Contains(member)) { unmatched++; break; }
                            if (!comparableInventory) { outsideInventoryWindow++; break; }
                            if (defaultCategory.HasValue && !comparableDefault) outsideDefaultWindow++;
                            switch (claim.DeclarationKind)
                            {
                                case ScopedLoggingDeclarationKind.ExplicitOverride:
                                    explicitOverrides++; break;
                                case ScopedLoggingDeclarationKind.InheritedDefault when comparableDefault:
                                    if (category == defaultCategory!.Value) inherited++;
                                    else contradictoryDeclarations++;
                                    break;
                                default:
                                    unresolvedDeclarations++; break;
                            }
                            if (comparableDefault)
                            {
                                if (category == defaultCategory!.Value) sameCategory++;
                                else differentCategory++;
                            }
                            break;
                        default: ambiguous++; break;
                    }
                }
                Add("approvedLoggingMemberCount", approvedMembers.Count, asOf, loggingSource, unit: "count");
                Add("observedLoggingMemberCount", observed, asOf, loggingSource, unit: "count");
                Add("loggingMemberDeniedCount", denied, asOf, loggingSource, unit: "count");
                Add("loggingMemberUnsupportedCount", unsupported, asOf, loggingSource, unit: "count");
                Add("loggingMemberUncollectedCount", notCollected, asOf, loggingSource, unit: "count");
                Add("loggingMemberAmbiguousCount", ambiguous, asOf, loggingSource, unit: "count");
                Add("loggingMemberUnmatchedInventoryCount", unmatched, asOf, loggingSource, unit: "count");
                Add("loggingMemberRejectedCount", rejected, asOf, loggingSource, unit: "count");
                Add("loggingMemberOutsideInventoryWindowCount", outsideInventoryWindow, asOf, loggingSource, unit: "count");
                Add("loggingMemberOutsideDefaultWindowCount", outsideDefaultWindow, asOf, loggingSource, unit: "count");
                Add("loggingMemberDeclaredOverrideCount", explicitOverrides, asOf, loggingSource, unit: "count");
                Add("loggingMemberCorroboratedInheritanceCount", inherited, asOf, loggingSource, unit: "count");
                Add("loggingMemberUnresolvedDeclarationCount", unresolvedDeclarations, asOf, loggingSource, unit: "count");
                Add("loggingMemberContradictoryDeclarationCount", contradictoryDeclarations, asOf, loggingSource, unit: "count");
                Add("loggingDeclarationCoverage", explicitOverrides + inherited == approvedMembers.Count &&
                    rejected == 0 ? "CompleteSourceSample" : "PartialEvidence", asOf, loggingSource);
                // Category differences are not proof of an explicit override or inheritance.
                if (comparableDefault && observed > unmatched + outsideInventoryWindow)
                {
                    Add("loggingMemberSameDefaultCategoryCount", sameCategory, asOf, loggingSource, unit: "count");
                    Add("loggingMemberDifferentDefaultCategoryCount", differentCategory, asOf, loggingSource, unit: "count");
                }
                memberGap = observed == approvedMembers.Count && rejected == 0 && unmatched == 0 && outsideInventoryWindow == 0 && contradictoryDeclarations == 0
                    ? "Observed" : "PartialEvidence";
            }
            Add("perContainerLoggingCoverage", memberGap, asOf, loggingSource);
        }
        if (allowed.ApproveAggregateTopology)
        {
            ProjectTopology(supplied.MountCounts, "container.approvedMounts",
                "readOnlyMountCount", "writableMountCount", "unknownModeMountCount");
            ProjectTopology(supplied.BindingCounts, "container.approvedBindings",
                "tcpBindingCount", "udpBindingCount", "otherProtocolBindingCount");
        }
        return new(RunStatus.Partial, Summary, rows.AsReadOnly());

        void ProjectTopology(SuppliedContainerCapture<SuppliedContainerTopologyCounts>? capture,
            string entity, string firstField, string secondField, string otherField)
        {
            cancellationToken.ThrowIfCancellationRequested();
            const string source = "Supplied aggregate topology; no reachability or effective access claim";
            string? gap = Reject(capture);
            if (gap is null)
            {
                var sample = capture!.Evidence;
                if (sample is null || !Enum.IsDefined(sample.Coverage))
                    gap = "InvalidEvidence";
                else if (sample.Coverage != ContainerInventoryCoverage.Observed)
                    gap = sample.First is null && sample.Second is null && sample.Other is null
                        ? sample.Coverage.ToString() : "InvalidEvidence";
                else if (sample.First is not { } first || sample.Second is not { } second ||
                    sample.Other is not { } other || first < 0 || second < 0 || other < 0)
                    gap = "InvalidEvidence";
                else if ((long)first + second + other > 8192)
                    gap = "OutsideSourceBudget";
                else
                {
                    Add(firstField, first, capture.CapturedAt, source, entity, "count");
                    Add(secondField, second, capture.CapturedAt, source, entity, "count");
                    Add(otherField, other, capture.CapturedAt, source, entity, "count");
                    gap = first + second + other == 0 ? "ObservedEmpty" : "Observed";
                }
            }
            Add("coverage", gap, asOf, source, entity);
        }

    }

    private static ApprovedContainerInventoryScope? Freeze(ApprovedContainerInventoryScope? scope)
    {
        if (scope?.ApprovedLoggingMembers is not { } members) return scope;
        int declared = members.Count;
        if (declared is <= 0 or > MaximumRows) return null;
        var copy = members.Take(MaximumRows + 1).ToArray();
        if (copy.Length != declared || copy.Contains(Guid.Empty) || copy.Distinct().Count() != declared) return null;
        return scope with { ApprovedLoggingMembers = Array.AsReadOnly(copy) };
    }
}
