using EMI.Domain;

namespace EMI.Application.Analysis;

internal static class ScopedDatabaseInventoryReport
{
    internal const string Guidance =
        "Approved supplied database metadata only. No live discovery, catalog query or reachability check was performed.";
    internal const int MaximumRowsPerSource = 256;
    private const long MaximumSingleFileBytes = 1L << 50;

    internal static Collection Project(ApprovedScopedDatabaseInventory approval, ScopedDatabaseInputs? supplied,
        DateTimeOffset acceptedAt, CancellationToken cancellationToken)
    {
        var rows = new List<Observation>();
        bool complete = true;
        Add(ScopedDatabaseChannels.Declarations, "database.declarations", supplied?.Declarations,
            item => item.OpaqueReference != Guid.Empty && item.Kind is
                ScopedDatabaseDeclarationKind.EngineDeclaration or ScopedDatabaseDeclarationKind.ConfiguredAssociation,
            (entity, distinct) =>
            {
                Field(entity, "engineDeclarations",
                    distinct.Count(item => item.Kind == ScopedDatabaseDeclarationKind.EngineDeclaration));
                Field(entity, "configuredAssociations",
                    distinct.Count(item => item.Kind == ScopedDatabaseDeclarationKind.ConfiguredAssociation));
            });
        AddOpaque(ScopedDatabaseChannels.ObservedInstances, "database.instances", supplied?.ObservedInstances,
            "independentlyObservedInstances");
        AddOpaque(ScopedDatabaseChannels.DatabaseCatalog, "database.catalog.databases", supplied?.Databases,
            "suppliedCatalogEntries");
        AddOpaque(ScopedDatabaseChannels.SchemaCatalog, "database.catalog.schemas", supplied?.Schemas,
            "suppliedCatalogEntries");
        AddOpaque(ScopedDatabaseChannels.ObjectCatalog, "database.catalog.objects", supplied?.Objects,
            "suppliedCatalogEntries");
        Add(ScopedDatabaseChannels.FileMetadata, "database.fileMetadata", supplied?.FileMetadata,
            item => item.OpaqueReference != Guid.Empty &&
                item.Role is ScopedDatabaseFileRole.Data or ScopedDatabaseFileRole.TransactionLog or ScopedDatabaseFileRole.Other &&
                (item.SizeBytes is null or (>= 0 and <= MaximumSingleFileBytes)) &&
                (item.LastModifiedAt is not { } modified || modified != default && modified <= acceptedAt),
            (entity, files) =>
            {
                Field(entity, "observedFiles", files.Count);
                Field(entity, "dataFileCount", files.Count(file => file.Role == ScopedDatabaseFileRole.Data));
                Field(entity, "transactionLogFileCount", files.Count(file => file.Role == ScopedDatabaseFileRole.TransactionLog));
                Field(entity, "otherFileCount", files.Count(file => file.Role == ScopedDatabaseFileRole.Other));
                int sizes = files.Count(file => file.SizeBytes.HasValue);
                Field(entity, "filesWithObservedSize", sizes);
                if (sizes > 0) Field(entity, "sumOfObservedSizeBytes", files.Sum(file => file.SizeBytes ?? 0));
                Field(entity, "filesWithObservedModificationTime", files.Count(file => file.LastModifiedAt.HasValue));
            },
            files => files.Select(file => file.OpaqueReference).Distinct().Count() == files.Count);
        cancellationToken.ThrowIfCancellationRequested();
        return new(complete ? RunStatus.Success : RunStatus.Partial, Guidance, rows.AsReadOnly());

        void AddOpaque(ScopedDatabaseChannels channel, string entity, ScopedDatabaseSource<Guid>? source, string field) =>
            Add(channel, entity, source, item => item != Guid.Empty, (name, distinct) => Field(name, field, distinct.Count));

        void Add<T>(ScopedDatabaseChannels channel, string entity, ScopedDatabaseSource<T>? source,
            Func<T, bool> isValid, Action<string, HashSet<T>> writeCount,
            Func<HashSet<T>, bool>? areConsistent = null)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if ((approval.Channels & channel) == 0)
                return;

            var coverage = Normalize(channel, source, isValid, out var distinct);
            if (distinct is not null && areConsistent?.Invoke(distinct) == false)
            {
                coverage = Coverage.Conflicting;
                distinct = null;
            }
            Field(entity, "coverage", coverage.ToString());
            if (distinct is not null)
                writeCount(entity, distinct);
            else
                complete = false;
        }

        Coverage Normalize<T>(ScopedDatabaseChannels channel, ScopedDatabaseSource<T>? source, Func<T, bool> isValid,
            out HashSet<T>? distinct)
        {
            distinct = null;
            if (source is null)
                return Coverage.Missing;
            if (source.Scope != approval.Scope || source.Snapshot != approval.Snapshot || source.Channel != channel ||
                source.CapturedAt < approval.StartsAt || source.CapturedAt > acceptedAt)
                return Coverage.ScopeMismatch;

            if (source.Status is ScopedDatabaseReadStatus.AccessDenied or ScopedDatabaseReadStatus.Unsupported)
                return source.Items is not null ? Coverage.Invalid : source.Status == ScopedDatabaseReadStatus.AccessDenied
                    ? Coverage.AccessDenied : Coverage.Unsupported;

            if (source.Status != ScopedDatabaseReadStatus.Supplied || source.Items is not { } items)
                return Coverage.Invalid;
            int expected = items.Count;
            if (expected is < 0 or > MaximumRowsPerSource)
                return Coverage.OutsideSourceBudget;

            HashSet<T> candidate = [];
            int visited = 0;
            foreach (var item in items)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (++visited > MaximumRowsPerSource)
                    return Coverage.OutsideSourceBudget;
                if (!isValid(item))
                    return Coverage.Invalid;
                candidate.Add(item);
            }
            if (visited != expected)
                return Coverage.Invalid;
            distinct = candidate;
            return candidate.Count == 0 ? Coverage.ObservedEmpty : Coverage.ObservedEntries;
        }

        void Field(string entity, string field, object value) =>
            rows.Add(new(entity, field, value, "Scoped supplied database evidence", acceptedAt.ToUniversalTime(),
                EvidenceType: "Inferred", Classification: DataClassification.Restricted));
    }

    private enum Coverage { Missing, ScopeMismatch, Invalid, Conflicting, OutsideSourceBudget, AccessDenied, Unsupported, ObservedEmpty, ObservedEntries }
}
