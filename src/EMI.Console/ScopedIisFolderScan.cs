using EMI.Abstractions;
using EMI.Application;
using EMI.Domain;
using EMI.Infrastructure.Windows.Collectors;

internal sealed class ScopedIisFolderScan : ICollector
{
    private readonly Guid operation = Guid.NewGuid();
    private readonly IisMetadataFolder[] folders;
    private readonly ScanOperationConsent consent;
    private readonly TimeProvider time;

    public ScopedIisFolderScan(IEnumerable<IisMetadataFolder> approved, TimeProvider time)
    {
        this.time = time;
        folders = approved.ToArray();
        if (folders.Length is < 1 or > WindowsIisFolderMetadataReader.MaximumFolders)
            throw new ArgumentException("An exact bounded list of folders is required.");
        var now = time.GetUtcNow();
        consent = new ScanOperationConsent(operation, folders.Select(folder =>
        {
            var request = WindowsIisFolderMetadataReader.Request(operation, folder);
            return new OperationApproval(Guid.NewGuid(), request.Scope, request.Budget, now, now.AddMinutes(1));
        }), time);
    }

    public CollectorDescriptor Descriptor { get; } = new("11", "IIS infrastructure");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        var rows = new List<Observation>();
        for (int i = 0; i < folders.Length; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var folder = folders[i];
            var (coverage, summary) = WindowsIisFolderMetadataReader.Read(consent, operation, folder, cancellationToken);
            string entity = FormattableString.Invariant($"iis.approvedMetadata.{i + 1}");
            var captured = time.GetUtcNow();
            Add("folderRelation", folder.Role.ToString());
            Add("folderMetadataCoverage", summary?.Limited == true ? "ObservedEntryLimit" : coverage);
            if (summary is { } sample)
            {
                Add("configurationMarkerCount", sample.ConfigurationMarkers, "count");
                Add("otherJsonCount", sample.OtherJson, "count");
                Add("textFileCount", sample.Text, "count");
                Add("logIndicatorCount", sample.LogIndicators, "count");
                Add("backupIndicatorCount", sample.BackupIndicators, "count");
                Add("deploymentIndicatorCount", sample.DeploymentIndicators, "count");
                Add("skippedReparseEntryCount", sample.ReparseEntriesSkipped, "count");
            }

            void Add(string field, object value, string? unit = null) =>
                rows.Add(new(entity, field, value, "Scoped immediate Windows directory metadata", captured,
                    Unit: unit, Classification: DataClassification.Restricted));
        }
        return Task.FromResult(new Collection(RunStatus.Partial,
            "Approved folders, immediate metadata only; inferred file categories do not prove content, runtime, or exposure.",
            rows.AsReadOnly()));
    }
}
