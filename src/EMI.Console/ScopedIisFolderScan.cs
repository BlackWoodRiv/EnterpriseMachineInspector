using EMI.Abstractions;
using EMI.Application;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Infrastructure.Windows.Collectors;

internal sealed class ScopedIisFolderScan : ICollector
{
    private readonly Guid operation = Guid.NewGuid();
    private readonly IisMetadataFolder[] folders;
    private readonly ScanOperationConsent consent;
    private readonly TimeProvider time;
    private readonly bool includeContent;
    private readonly IisFolderHintSelection? hints;

    public ScopedIisFolderScan(IEnumerable<IisMetadataFolder> approved, bool includeContent, TimeProvider time,
        IisFolderHintSelection? hints = null)
    {
        this.time = time;
        this.includeContent = includeContent;
        this.hints = hints;
        folders = approved.ToArray();
        if (folders.Length is < 1 or > WindowsIisFolderMetadataReader.MaximumFolders)
            throw new ArgumentException("An exact bounded list of folders is required.");
        var now = time.GetUtcNow();
        var requests = folders.Select(folder => WindowsIisFolderMetadataReader.Request(operation, folder)).ToList();
        if (includeContent)
            foreach (var folder in folders.Where(folder => folder.Role == IisMetadataFolderRole.ApplicationRoot))
                foreach (var kind in Enum.GetValues<IisConfigContentKind>())
                    requests.Add(WindowsIisConfigContentReader.Request(operation, folder, kind));
        consent = new ScanOperationConsent(operation, requests.Select(request =>
            new OperationApproval(Guid.NewGuid(), request.Scope, request.Budget, now, now.AddMinutes(1))), time);
    }

    public CollectorDescriptor Descriptor { get; } = new("11", "IIS infrastructure");

    private IReadOnlyList<ApplicationRootMarkerEvidence>? readyRootEvidence;

    internal IReadOnlyList<ApplicationRootMarkerEvidence> TakeRootEvidence() =>
        Interlocked.Exchange(ref readyRootEvidence, null) ?? [];

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        Interlocked.Exchange(ref readyRootEvidence, null);
        var rootEvidence = new List<ApplicationRootMarkerEvidence>();
        var rows = new List<Observation>();
        if (hints is { } selection)
        {
            var observedAt = time.GetUtcNow();
            AddCount("matchedApprovedApplicationRoots", selection.MatchedRoots);
            AddCount("rejectedApplicationDeclarations", selection.RejectedDeclarations);
            AddCount("ambiguousApplicationDeclarations", selection.AmbiguousDeclarations);
            void AddCount(string field, int count) =>
                rows.Add(new("iis.suppliedRootSelection", field, count, "Inert supplied IIS XML and operator-approved roots",
                    observedAt, Unit: "count", EvidenceType: "Inferred", Classification: DataClassification.Restricted));
        }
        for (int i = 0; i < folders.Length; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var folder = folders[i];
            var (coverage, summary) = WindowsIisFolderMetadataReader.Read(consent, operation, folder, cancellationToken);
            if (folder.Role == IisMetadataFolderRole.ApplicationRoot &&
                hints?.ApprovedRootIds.TryGetValue(folder.Path, out Guid rootKey) == true)
            {
                var state = summary switch
                {
                    { Limited: false, ReparseEntriesSkipped: 0 } => ApplicationMarkerCoverage.Observed,
                    not null => ApplicationMarkerCoverage.Partial,
                    _ when coverage == "AccessDenied" => ApplicationMarkerCoverage.AccessDenied,
                    _ => ApplicationMarkerCoverage.Unavailable
                };
                rootEvidence.Add(new(rootKey, state, summary?.ConfigurationMarkers));
            }
            string entity = FormattableString.Invariant($"iis.approvedMetadata.{i + 1}");
            var captured = time.GetUtcNow();
            Add("folderRelation", folder.Role.ToString());
            Add("folderMetadataCoverage", summary?.Limited == true ? "ObservedEntryLimit" : coverage);
            if (summary is { } sample)
            {
                Add("skippedReparseEntryCount", sample.ReparseEntriesSkipped, "count");
                foreach (var category in sample.PurposeCounts)
                {
                    if (category.Folders > 0) Add("inferredFolder" + category.Purpose + "Count", category.Folders, "count", inferred: true);
                    if (category.Files > 0) Add("inferredFile" + category.Purpose + "Count", category.Files, "count", inferred: true);
                }
            }
            if (summary is { } files && folder.Role != IisMetadataFolderRole.SeparatelyApprovedPeerParent)
            {
                Add("configurationMarkerCount", files.ConfigurationMarkers, "count");
                Add("otherJsonCount", files.OtherJson, "count");
                Add("textFileCount", files.Text, "count");
                Add("logIndicatorCount", files.LogIndicators, "count");
                Add("backupIndicatorCount", files.BackupIndicators, "count");
                Add("deploymentIndicatorCount", files.DeploymentIndicators, "count");
            }

            if (includeContent && folder.Role == IisMetadataFolderRole.ApplicationRoot && summary is not null)
            {
                var xml = WindowsIisConfigContentReader.Read(consent, operation, folder, IisConfigContentKind.WebConfig,
                    cancellationToken);
                var json = WindowsIisConfigContentReader.Read(consent, operation, folder, IisConfigContentKind.AppSettings,
                    cancellationToken);
                Add("webConfigDebugCoverage", xml.Coverage, inspected: true);
                Add("appSettingsLoggingCoverage", json.Coverage, inspected: true);
                if (xml.Debug is { } debug) Add("declaredCompilationDebug", debug, inspected: true);
                if (json.Logging is { } logging) Add("declaredDefaultLogLevel", logging.ToString(), inspected: true);
                if (xml.Inference is { } xmlInference)
                    rows.AddRange(InferenceObservations(xmlInference, entity + ".webConfig", captured));
                if (json.Inference is { } jsonInference)
                    rows.AddRange(InferenceObservations(jsonInference, entity + ".appSettings", captured));
            }

            void Add(string field, object value, string? unit = null, bool inspected = false, bool inferred = false) =>
                rows.Add(new(entity, field, value, inspected ? "Scoped non-sensitive configuration setting" : "Scoped immediate Windows directory metadata", captured,
                    Unit: unit, EvidenceType: inspected ? "Configured" : inferred ? "Inferred" : "Observed", Classification: DataClassification.Restricted));
        }
        Interlocked.Exchange(ref readyRootEvidence, rootEvidence.AsReadOnly());
        return Task.FromResult(new Collection(RunStatus.Partial,
            includeContent
                ? "Approved folder metadata and bounded Debug/log-level declarations only; no raw values, credentials or runtime verification."
                : "Approved folders, immediate metadata only; inferred file categories do not prove content, runtime, or exposure.",
            rows.AsReadOnly()));
    }
    internal static IEnumerable<Observation> InferenceObservations(InferenceResult result, string sourceLabel,
        DateTimeOffset captured)
    {
        yield return new(sourceLabel, "configurationInferenceCoverage", result.Coverage, "Bounded configuration inference",
            captured, EvidenceType: "Observed", Classification: DataClassification.Restricted);
        foreach (var finding in result.Findings)
        {
            yield return new(sourceLabel, "inference." + finding.Id, finding.Description, "Bounded configuration inference",
                captured, ValueStatus: finding.Outcome, EvidenceType: "Inferred", Confidence: "Unverified",
                Classification: DataClassification.Restricted, Unit: finding.Category);
            if (finding.Basis.Length > 0)
                yield return new(sourceLabel, "inferenceBasis." + finding.Id, finding.Basis, "Bounded configuration inference",
                    captured, EvidenceType: "Inferred", Classification: DataClassification.Restricted);
        }
    }

}
