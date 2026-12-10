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
    SuppliedInventoryCount? InstalledPackages = null);

/// <summary>Reports independent supplied software evidence, including separately authorized observations of installed packages.</summary>
public sealed class ScopedSoftwareInventoryCollector(ApprovedSoftwareInventoryScope? approval,
    Func<ApprovedSoftwareInventoryScope, CancellationToken, ValueTask<SuppliedSoftwareInventoryInputs>> provider,
    TimeProvider clock) : ICollector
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
            AddCount("software.approvedPortableMarkers", "Supplied approved portable application marker count", "portableMarkerCount", supplied.PortableMarkers);
        if (allowed.Sources.HasFlag(ApprovedSoftwareInventorySources.InstalledPackages))
            AddCount("software.approvedInstalledPackages", "Supplied observed installed package inventory",
                "observedInstalledPackageCount", supplied.InstalledPackages);

        return new(RunStatus.Partial, "Approved supplied software evidence. Installed package observations have their own source coverage.",
            rows.AsReadOnly());

        string? ScopeState(Guid scope, Guid snapshot, DateTimeOffset captured) =>
            scope != allowed.Scope || snapshot != allowed.Snapshot ? "ScopeMismatch" :
            captured < allowed.StartsAt || captured > now ? "OutsideCaptureWindow" : null;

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
