using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

[Flags]
public enum ApprovedSoftwareInventorySources
{
    None = 0, PackageDeclaration = 1, EnabledFeatures = 2, PortableMarkers = 4, InstalledPackages = 8
}
public enum SuppliedInventoryCountCoverage { Observed, AccessDenied, Unsupported, NotCollected }

public sealed record ApprovedSoftwareInventoryScope(Guid Scope, Guid Snapshot, DateTimeOffset StartsAt,
    DateTimeOffset ExpiresAt, ApprovedSoftwareInventorySources Sources);
public sealed record SuppliedPackageDeclaration(Guid Scope, Guid Snapshot, DateTimeOffset CapturedAt,
    MsixManifestReadStatus ReadStatus, ReadOnlyMemory<byte> Manifest);
public sealed record SuppliedInventoryCount(Guid Scope, Guid Snapshot, DateTimeOffset CapturedAt,
    SuppliedInventoryCountCoverage Coverage, int? Count = null);
public readonly record struct SuppliedSoftwareInventoryInputs(SuppliedPackageDeclaration? Package = null,
    SuppliedInventoryCount? EnabledFeatures = null, SuppliedInventoryCount? PortableMarkers = null,
    SuppliedInventoryCount? InstalledPackages = null,
    SuppliedPortableMarkerBatch? PortableMarkerBatch = null);

public enum PortableMarkerState { Present, Missing, AccessDenied, Unsupported, NotCollected }
public readonly record struct SuppliedPortableMarker(Guid Reference, PortableMarkerState State);
/// <summary>Normalized, already supplied marker evidence; references are never emitted.
/// This is not a file search or a claim that a marker proves an installed application.</summary>
public sealed record SuppliedPortableMarkerBatch(Guid Scope, Guid Snapshot, DateTimeOffset CapturedAt,
    IReadOnlyList<SuppliedPortableMarker> Markers);

/// <summary>Reports independent supplied software evidence, including separately authorized observations of installed packages.</summary>
public sealed class ScopedSoftwareInventoryCollector(ApprovedSoftwareInventoryScope? approval,
    Func<ApprovedSoftwareInventoryScope, CancellationToken, ValueTask<SuppliedSoftwareInventoryInputs>> provider,
    TimeProvider clock, bool reportPortableMarkerSlots = false) : ICollector
{
    private const ApprovedSoftwareInventorySources All = ApprovedSoftwareInventorySources.PackageDeclaration |
        ApprovedSoftwareInventorySources.EnabledFeatures | ApprovedSoftwareInventorySources.PortableMarkers |
        ApprovedSoftwareInventorySources.InstalledPackages;
    private const int MaximumCount = 8192;
    private readonly Func<ApprovedSoftwareInventoryScope, CancellationToken, ValueTask<SuppliedSoftwareInventoryInputs>> read =
        provider ?? throw new ArgumentNullException(nameof(provider));
    private readonly TimeProvider time = clock ?? throw new ArgumentNullException(nameof(clock));

    public CollectorDescriptor Descriptor { get; } = new("08", "Installed software");

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var started = time.GetUtcNow();
        if (approval is not { } allowed || allowed.Scope == Guid.Empty || allowed.Snapshot == Guid.Empty ||
            allowed.StartsAt == default || started < allowed.StartsAt || started >= allowed.ExpiresAt ||
            allowed.Sources == ApprovedSoftwareInventorySources.None || (allowed.Sources & ~All) != 0)
            return new(RunStatus.Skipped, "An active explicit scope is required for supplied software inventory.",
                [], "SoftwareInventoryScopeNotApproved");

        var supplied = await read(allowed, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        var now = time.GetUtcNow();
        if (now < started || now >= allowed.ExpiresAt)
            return new(RunStatus.Partial, "The approved software inventory window closed before acceptance.",
                [], "SoftwareInventoryWindowClosed");

        var rows = new List<Observation>();
        if (allowed.Sources.HasFlag(ApprovedSoftwareInventorySources.PackageDeclaration))
        {
            const string entity = "software.approvedPackageDeclaration";
            const string source = "Scoped supplied MSIX/AppX declaration";
            var package = supplied.Package;
            Collection? declaration = null;
            string state;
            if (package is null)
                state = "NotCollected";
            else if (ScopeState(package.Scope, package.Snapshot, package.CapturedAt) is { } problem)
                state = problem;
            else if (!Enum.IsDefined(package.ReadStatus) ||
                (package.ReadStatus != MsixManifestReadStatus.Read && !package.Manifest.IsEmpty))
                state = "InvalidEvidence";
            else
            {
                declaration = MsixManifestSummary.CreateReport(package.ReadStatus, package.Manifest,
                    package.CapturedAt.ToUniversalTime());
                // Reading bytes is not the same as successfully interpreting a declaration.
                state = package.ReadStatus switch
                {
                    MsixManifestReadStatus.AccessDenied => "NotAccessible",
                    MsixManifestReadStatus.NotCollected => "NotCollected",
                    MsixManifestReadStatus.Unavailable => "Unresolved",
                    _ => declaration.Observations.Single(row => row.Field == "manifestStatus").Value switch
                    {
                        nameof(MsixManifestStatus.Observed) => "Present",
                        nameof(MsixManifestStatus.Absent) => "Missing",
                        string manifestStatus => manifestStatus,
                        _ => "Unresolved"
                    }
                };
            }

            rows.Add(new(entity, "evidenceCoverage", state, source, now,
                EvidenceType: "Inferred", Classification: DataClassification.Restricted));
            if (declaration is not null)
                rows.AddRange(declaration.Observations.Select(row =>
                    row with { Entity = entity, Classification = DataClassification.Restricted }));
        }
        if (allowed.Sources.HasFlag(ApprovedSoftwareInventorySources.EnabledFeatures))
            AddCount("software.approvedFeatures", "Supplied enabled Windows feature count", "enabledFeatureCount", supplied.EnabledFeatures);
        if (allowed.Sources.HasFlag(ApprovedSoftwareInventorySources.PortableMarkers))
        {
            if (supplied.PortableMarkerBatch is { } batch)
                AddPortableBatch(batch, supplied.PortableMarkers is not null);
            else
                AddCount("software.approvedPortableMarkers", "Supplied approved portable application marker count", "portableMarkerCount", supplied.PortableMarkers);
        }
        if (allowed.Sources.HasFlag(ApprovedSoftwareInventorySources.InstalledPackages))
            AddCount("software.approvedInstalledPackages", "Supplied observed installed package inventory",
                "observedInstalledPackageCount", supplied.InstalledPackages);

        return new(RunStatus.Partial, "Approved supplied software evidence. Installed package observations have their own source coverage.",
            rows.AsReadOnly());

        string? ScopeState(Guid scope, Guid snapshot, DateTimeOffset captured) =>
            scope != allowed.Scope || snapshot != allowed.Snapshot ? "ScopeMismatch" :
            captured < allowed.StartsAt || captured > now ? "OutsideCaptureWindow" : null;

        void AddPortableBatch(SuppliedPortableMarkerBatch batch, bool hasLegacyCount)
        {
            const string entity = "software.approvedPortableMarkers";
            const string source = "Supplied normalized portable application marker evidence";
            string? problem = hasLegacyCount ? "Ambiguous" : ScopeState(batch.Scope, batch.Snapshot, batch.CapturedAt);
            var markers = batch.Markers;
            int declaredCount = markers?.Count ?? -1;
            if (problem is null && declaredCount <= 0)
                problem = "InvalidEvidence";
            if (problem is null && declaredCount > MaximumCount)
                problem = "LimitExceeded";
            var unique = new Dictionary<Guid, PortableMarkerState>();
            // The local CLI chooses up to sixteen ordered entries. Never emit opaque references.
            List<PortableMarkerState>? slots = reportPortableMarkerSlots && declaredCount is >= 1 and <= 16
                ? new(declaredCount) : null;
            if (problem is null && markers is not null)
            {
                int examined = 0;
                foreach (var marker in markers)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (++examined > declaredCount || examined > MaximumCount)
                    {
                        problem = "InvalidEvidence";
                        break;
                    }
                    if (unique.Count >= MaximumCount || marker.Reference == Guid.Empty || !Enum.IsDefined(marker.State))
                    {
                        problem = "InvalidEvidence";
                        break;
                    }
                    if (!unique.TryAdd(marker.Reference, marker.State))
                    {
                        problem = "Ambiguous";
                        break;
                    }
                    slots?.Add(marker.State);
                }
                if (problem is null && (examined != declaredCount || markers.Count != declaredCount))
                    problem = "InvalidEvidence";
            }

            // Never disclose partial counts from structurally invalid or expired input.
            var acceptedAt = time.GetUtcNow();
            if (acceptedAt < now || acceptedAt >= allowed.ExpiresAt)
                problem = "OutsideCaptureWindow";
            bool accepted = problem is null;
            int present = unique.Values.Count(value => value == PortableMarkerState.Present);
            int missing = unique.Values.Count(value => value == PortableMarkerState.Missing);
            bool complete = accepted && present + missing == unique.Count;
            string state = problem ?? (complete ? "CompleteSourceSample" : "Partial");
            rows.Add(new(entity, "evidenceCoverage", state, source, now,
                EvidenceType: "Inferred", Classification: DataClassification.Restricted));
            Add("portableMarkerCount", complete ? present : null, complete ? "Present" : problem ?? "Unresolved");
            foreach (var (field, count) in new (string, int)[]
            {
                ("sampledMarkerCount", unique.Count),
                ("observedPresentMarkerCount", present),
                ("missingMarkerCount", missing),
                ("deniedMarkerCount", unique.Values.Count(value => value == PortableMarkerState.AccessDenied)),
                ("unsupportedMarkerCount", unique.Values.Count(value => value == PortableMarkerState.Unsupported)),
                ("uncollectedMarkerCount", unique.Values.Count(value => value == PortableMarkerState.NotCollected))
            })
                Add(field, accepted ? count : null, accepted ? "Present" : problem!);

            if (accepted && slots is not null)
            {
                for (int i = 0; i < slots.Count; i++)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    string status = slots[i] switch
                    {
                        PortableMarkerState.Present => "Present",
                        PortableMarkerState.Missing => "Missing",
                        PortableMarkerState.AccessDenied => "NotAccessible",
                        PortableMarkerState.Unsupported => "NotSupported",
                        _ => "NotCollected"
                    };
                    string selection = (i + 1).ToString(System.Globalization.CultureInfo.InvariantCulture);
                    rows.Add(new("software.approvedPortableMarker." + selection, "markerMetadataState", status, source,
                        batch.CapturedAt.ToUniversalTime(), EvidenceType: slots[i] == PortableMarkerState.NotCollected ? "NotChecked" : "Observed",
                        Classification: DataClassification.Restricted));
                }
            }

            void Add(string field, int? count, string status) =>
                rows.Add(new(entity, field, count, source, (accepted ? batch.CapturedAt : now).ToUniversalTime(),
                    Unit: "count", ValueStatus: status, EvidenceType: accepted ? "Inferred" : "NotChecked",
                    Classification: DataClassification.Restricted));
        }

        void AddCount(string entity, string source, string field, SuppliedInventoryCount? evidence)
        {
            string status = evidence switch
            {
                null => "NotCollected",
                _ when ScopeState(evidence.Scope, evidence.Snapshot, evidence.CapturedAt) is { } problem => problem,
                { Coverage: SuppliedInventoryCountCoverage.Observed, Count: >= 0 and <= MaximumCount } => "Present",
                { Coverage: SuppliedInventoryCountCoverage.Observed, Count: > MaximumCount } => "LimitExceeded",
                { Coverage: SuppliedInventoryCountCoverage.AccessDenied, Count: null } => "NotAccessible",
                { Coverage: SuppliedInventoryCountCoverage.Unsupported, Count: null } => "NotSupported",
                { Coverage: SuppliedInventoryCountCoverage.NotCollected, Count: null } => "NotCollected",
                _ => "InvalidEvidence"
            };
            var accepted = status == "Present";
            rows.Add(new(entity, "evidenceCoverage", status, source, now,
                EvidenceType: "Inferred", Classification: DataClassification.Restricted));
            rows.Add(new(entity, field, accepted ? evidence?.Count : null, source,
                (accepted ? evidence!.CapturedAt : now).ToUniversalTime(), Unit: "count", ValueStatus: status,
                EvidenceType: accepted ? "Observed" : "NotChecked", Classification: DataClassification.Restricted));
        }
    }
}
