using EMI.Abstractions;
using EMI.Application;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Infrastructure.Windows.Collectors;

internal static class ScopedDatabaseFileScan
{
    internal static OperationRequest[] Validate(Guid scope, string root, IReadOnlyList<string> files)
    {
        if (files.Count is < 1 or > WindowsDatabaseFileMetadataProvider.MaximumFiles)
            throw new ArgumentException("Expected a bounded set of database filenames.");
        var requests = files.Select(file => WindowsDatabaseFileMetadataProvider.CreateRequest(scope, root, file)).ToArray();
        if (requests.Select(r => r.Scope.ResourceId).Distinct(StringComparer.OrdinalIgnoreCase).Count() != requests.Length)
            throw new ArgumentException("Expected distinct database filenames.");
        return requests;
    }

    internal static async Task<IReadOnlyList<DatabaseFileAssociation>> ReadAssociationsAsync(Stream input,
        int fileCount, CancellationToken token)
    {
        var buffer = new byte[DatabaseFileAssociationEvidence.MaximumBytes + 1];
        try
        {
            int length = 0;
            while (length < buffer.Length)
            {
                int read = await input.ReadAsync(buffer.AsMemory(length), token);
                if (read == 0) break;
                length += read;
            }
            return DatabaseFileAssociationEvidence.Parse(buffer.AsMemory(0, length), fileCount);
        }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(buffer); }
    }

    internal static ICollector Create(string root, IReadOnlyList<string> files, TimeProvider clock,
        IReadOnlyList<DatabaseFileAssociation>? links = null)
    {
        var scope = Guid.NewGuid();
        var now = clock.GetUtcNow();
        var expires = now.AddMinutes(2);
        var names = files.ToArray();
        var requests = Validate(scope, root, names);
        var consent = new ScanOperationConsent(scope, requests.Select(request =>
            new OperationApproval(Guid.NewGuid(), request.Scope, request.Budget, now, expires)).ToArray(), clock);
        var approval = new ApprovedScopedDatabaseInventory(scope, Guid.NewGuid(), now, expires,
            ScopedDatabaseChannels.FileMetadata);
        return new Collector(names, links?.ToArray(), approval, name => name.EndsWith(".ldf", StringComparison.OrdinalIgnoreCase)
            ? ScopedDatabaseFileRole.TransactionLog : ScopedDatabaseFileRole.Data,
            (name, token) => WindowsDatabaseFileMetadataProvider.Read(scope, root, name, consent, token), clock);
    }

    private sealed class Collector(string[] files, DatabaseFileAssociation[]? links, ApprovedScopedDatabaseInventory approval,
        Func<string, ScopedDatabaseFileRole> roleHint, Func<string, CancellationToken, WindowsDatabaseFileMetadataProvider.Sample> read,
        TimeProvider clock) : ICollector
    {
        public CollectorDescriptor Descriptor { get; } = new("14", "Databases");

        public async Task<Collection> CollectAsync(CancellationToken token)
        {
            var states = new Dictionary<DatabaseFileMetadataStatus, int>();
            var fileObservations = new List<DatabaseFileAssociationObservation>();
            var inner = new ScopedDatabaseInventoryCollector(approval, (_, cancellation) =>
            {
                var observed = new List<ScopedDatabaseFileMetadata>();
                foreach (string file in files)
                {
                    cancellation.ThrowIfCancellationRequested();
                    var sample = read(file, cancellation);
                    states[sample.Status] = states.GetValueOrDefault(sample.Status) + 1;
                    if (links is not null)
                        fileObservations.Add(new(sample.Status == DatabaseFileMetadataStatus.Observed,
                            Path.GetExtension(file).ToLowerInvariant() switch
                            {
                                ".mdf" or ".ndf" or ".ldf" => DatabaseFileProviderHint.SqlServer,
                                ".sqlite" or ".sqlite3" => DatabaseFileProviderHint.Sqlite,
                                _ => DatabaseFileProviderHint.Unknown
                            }));
                    if (sample.Status == DatabaseFileMetadataStatus.Observed)
                        observed.Add(new(Guid.NewGuid(), roleHint(file), sample.Bytes));
                }

                ScopedDatabaseSource<ScopedDatabaseFileMetadata>? source = observed.Count > 0 ||
                    states.GetValueOrDefault(DatabaseFileMetadataStatus.Missing) == files.Length
                    ? new(approval.Scope, approval.Snapshot, clock.GetUtcNow(), ScopedDatabaseChannels.FileMetadata,
                        ScopedDatabaseReadStatus.Supplied, observed.AsReadOnly()) : null;
                if (source is null && (states.GetValueOrDefault(DatabaseFileMetadataStatus.AccessDenied) == files.Length ||
                    states.GetValueOrDefault(DatabaseFileMetadataStatus.Unsupported) == files.Length))
                    source = new(approval.Scope, approval.Snapshot, clock.GetUtcNow(), ScopedDatabaseChannels.FileMetadata,
                        states.ContainsKey(DatabaseFileMetadataStatus.AccessDenied)
                            ? ScopedDatabaseReadStatus.AccessDenied : ScopedDatabaseReadStatus.Unsupported);
                return ValueTask.FromResult(new ScopedDatabaseInputs(FileMetadata: source));
            }, clock);

            var result = await inner.CollectAsync(token).ConfigureAwait(false);
            if (result.ErrorCode is not null) return result;
            var at = clock.GetUtcNow();
            if (at >= approval.ExpiresAt || at < approval.StartsAt)
                return new(RunStatus.Partial, "Database file approval expired before publication.", [], "DatabaseEvidenceWindowClosed");
            const string entity = "database.approvedLocalFileScope";
            const string sourceLabel = "Attributes-only check of exact approved database-file markers";
            var rows = result.Observations.Select(r => r with { Source = sourceLabel }).ToList();
            if (links is not null) rows.AddRange(DatabaseFileAssociationEvidence.Project(links, fileObservations, at));
            int known = states.GetValueOrDefault(DatabaseFileMetadataStatus.Observed) +
                states.GetValueOrDefault(DatabaseFileMetadataStatus.Missing);
            Add("fileScopeCoverage", known == files.Length ? "CompleteAuthorizedSample" : "PartialAuthorizedSample");
            foreach (var state in Enum.GetValues<DatabaseFileMetadataStatus>())
                Add("file" + state + "Count", states.GetValueOrDefault(state), "count");
            return result with { Status = RunStatus.Partial, Observations = rows.AsReadOnly(),
                Coverage = "Approved local database-file marker metadata. Roles and provider families are extension hints. Supplied associations are not proof that an application uses a file." };

            void Add(string field, object value, string? unit = null) =>
                rows.Add(new(entity, field, value, sourceLabel, at.ToUniversalTime(), Unit: unit,
                    EvidenceType: "Inferred", Classification: DataClassification.Restricted));
        }
    }
}
