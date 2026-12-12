using EMI.Abstractions;
using EMI.Application;
using EMI.Domain;
using EMI.Infrastructure.Windows.Collectors;

internal readonly record struct FileInventoryProgress(int Root, int Total, DataMetadataProgress? Counts, string? Outcome);

internal sealed class ScopedDataMetadataScan : ICollector
{
    private readonly Guid operation = Guid.NewGuid();
    private readonly IReadOnlyList<string> roots;
    private readonly Action<FileInventoryProgress>? progress;
    private readonly TimeProvider time;
    private readonly DataMetadataBudget budget;
    private readonly ScanOperationConsent consent;

    public ScopedDataMetadataScan(IReadOnlyList<string> roots, TimeProvider time,
        Action<FileInventoryProgress>? progress = null, DataMetadataBudget? budget = null)
    {
        ArgumentNullException.ThrowIfNull(roots);
        ArgumentNullException.ThrowIfNull(time);
        this.budget = budget ?? DataMetadataBudget.Default;
        if (roots.Count is < 1 or > WindowsDataMetadataInventory.MaximumRoots || !this.budget.IsValid)
            throw new ArgumentException("Expected a bounded set of expressly approved data roots and limits.");
        this.roots = Array.AsReadOnly(roots.ToArray());
        this.time = time;
        this.progress = progress;
        var approvedAt = time.GetUtcNow();
        var grants = this.roots.Select(root => WindowsDataMetadataInventory.Request(operation, root, this.budget))
            .Select(request => new OperationApproval(Guid.NewGuid(), request.Scope, request.Budget,
                approvedAt, approvedAt.AddMinutes(3))).ToArray();
        consent = new ScanOperationConsent(operation, grants, time);
    }

    public CollectorDescriptor Descriptor { get; } = new("19", "File system");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        var rows = new List<Observation>();
        bool limited = false;
        for (int i = 0; i < roots.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int rootNumber = i + 1;
            progress?.Invoke(new(rootNumber, roots.Count, null, null));
            var (coverage, summary) = WindowsDataMetadataInventory.Read(consent, operation, roots[i], cancellationToken,
                progress is null ? null : counts => progress(new(rootNumber, roots.Count, counts, null)), budget, time);
            progress?.Invoke(new(rootNumber, roots.Count,
                summary is null ? null : new(summary.Examined, summary.Files, summary.Folders), coverage));
            var entity = FormattableString.Invariant($"fileSystem.dataScope.{i + 1}");
            var captured = time.GetUtcNow();
            Add("dataInventoryCoverage", coverage);
            // The chosen drive letter labels the selection without exporting its folder path.
            Add("selectedDriveLetter", roots[i][..2].ToUpperInvariant());
            Add("entryBudget", budget.Entries, "entries");
            Add("depthBudget", budget.Depth, "levels");
            Add("traversalTimeBudget", budget.Seconds, "seconds");
            if (summary is { } sample)
            {
                Add("directoryCandidateBudget", WindowsDataMetadataInventory.DirectoryCandidateBudget, "entries");
                Add("directoryRetainedFileBudget", WindowsDataMetadataInventory.DirectoryRetainedFileBudget, "files");
                Add("candidateEntriesExamined", sample.CandidateEntriesExamined, "count");
                Add("knownOmittedFileCount", sample.KnownOmittedFileEntries, "count");
                Add("saturatedDirectoryCandidateWindowCount", sample.SaturatedDirectoryCandidateWindows, "count");
                Add("examinedEntryCount", sample.Examined, "count");
                Add("observedFileCount", sample.Files, "count");
                Add("observedFolderCount", sample.Folders, "count");
                Add("unreadableDirectoryCount", sample.UnreadableDirectories, "count");
                Add("deniedDirectoryCount", sample.DeniedDirectories, "count");
                Add("missingDirectoryCount", sample.MissingDirectories, "count");
                Add("ioFailureDirectoryCount", sample.IoFailureDirectories, "count");
                Add("traversalTimeLimitReached", sample.TimeLimitReached);
                Add("rejectedNameCount", sample.RejectedNames, "count");
                Add("skippedReparseEntryCount", sample.SkippedReparsePoints, "count");
                Add("protectedEntryCount", sample.ProtectedEntries, "count");
                Add("depthLimitedDirectoryCount", sample.DepthLimitedDirectories, "count");
                Add("entryLimitReached", sample.EntryLimitReached);
                foreach (var item in sample.PurposeCounts)
                {
                    if (item.Files > 0) Add("inferredFile" + item.Purpose + "Count", item.Files, "count", true);
                    if (item.Folders > 0) Add("inferredFolder" + item.Purpose + "Count", item.Folders, "count", true);
                }
            }
            limited |= summary is null || summary.CoverageLimited;

            void Add(string field, object value, string? unit = null, bool inferred = false) =>
                rows.Add(new(entity, field, value, "Scoped non-Windows volume metadata", captured, Unit: unit,
                    EvidenceType: inferred ? "Inferred" : "Observed", Classification: DataClassification.Restricted));
        }

        return Task.FromResult(new Collection(limited ? RunStatus.Partial : RunStatus.Success,
            "Aggregate counts within explicit data roots only. No file contents, names, or paths are collected into the report.",
            rows.AsReadOnly()));
    }
}
