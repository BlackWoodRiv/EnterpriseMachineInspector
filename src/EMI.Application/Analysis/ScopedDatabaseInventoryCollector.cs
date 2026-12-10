using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

[Flags]
public enum ScopedDatabaseChannels
{
    None = 0,
    Declarations = 1,
    ObservedInstances = 2,
    DatabaseCatalog = 4,
    SchemaCatalog = 8,
    ObjectCatalog = 16,
    FileMetadata = 32,
    // Preserve the original approval bundle. File metadata requires a separately set flag.
    All = Declarations | ObservedInstances | DatabaseCatalog | SchemaCatalog | ObjectCatalog
}

public enum ScopedDatabaseReadStatus { Unspecified, Supplied, AccessDenied, Unsupported }
public enum ScopedDatabaseDeclarationKind { Unspecified, EngineDeclaration, ConfiguredAssociation }
public enum ScopedDatabaseFileRole { Unspecified, Data, TransactionLog, Other }

/// <summary>Caller authorization for specific normalized evidence channels from one snapshot.</summary>
public sealed record ApprovedScopedDatabaseInventory(Guid Scope, Guid Snapshot, DateTimeOffset StartsAt,
    DateTimeOffset ExpiresAt, ScopedDatabaseChannels Channels);

/// <summary>Opaque keys are used for bounded deduplication only and do not enter the report.</summary>
public readonly record struct ScopedDatabaseDeclaration(Guid OpaqueReference, ScopedDatabaseDeclarationKind Kind);

/// <summary>Normalized file metadata supplied by the approved producer; never a path or a content sample.</summary>
public readonly record struct ScopedDatabaseFileMetadata(Guid OpaqueReference, ScopedDatabaseFileRole Role,
    long? SizeBytes = null, DateTimeOffset? LastModifiedAt = null);

public sealed record ScopedDatabaseSource<T>(Guid Scope, Guid Snapshot, DateTimeOffset CapturedAt,
    ScopedDatabaseChannels Channel, ScopedDatabaseReadStatus Status, IReadOnlyList<T>? Items = null);

public sealed record ScopedDatabaseInputs(
    ScopedDatabaseSource<ScopedDatabaseDeclaration>? Declarations = null,
    ScopedDatabaseSource<Guid>? ObservedInstances = null,
    ScopedDatabaseSource<Guid>? Databases = null,
    ScopedDatabaseSource<Guid>? Schemas = null,
    ScopedDatabaseSource<Guid>? Objects = null,
    ScopedDatabaseSource<ScopedDatabaseFileMetadata>? FileMetadata = null);

/// <summary>Opt-in adapter for pre-supplied metadata only. It has no engine, filesystem or network dependency.</summary>
public sealed class ScopedDatabaseInventoryCollector(ApprovedScopedDatabaseInventory? approval,
    Func<ApprovedScopedDatabaseInventory, CancellationToken, ValueTask<ScopedDatabaseInputs>> suppliedEvidence,
    TimeProvider clock) : ICollector
{
    private readonly Func<ApprovedScopedDatabaseInventory, CancellationToken, ValueTask<ScopedDatabaseInputs>> read =
        suppliedEvidence ?? throw new ArgumentNullException(nameof(suppliedEvidence));
    private readonly TimeProvider time = clock ?? throw new ArgumentNullException(nameof(clock));

    public CollectorDescriptor Descriptor { get; } = new("14", "Databases");

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        DateTimeOffset started = time.GetUtcNow();
        if (approval is null || approval.Scope == Guid.Empty || approval.Snapshot == Guid.Empty ||
            approval.StartsAt == default || approval.ExpiresAt <= approval.StartsAt ||
            started < approval.StartsAt || started >= approval.ExpiresAt ||
            approval.Channels == ScopedDatabaseChannels.None ||
            (approval.Channels & ~(ScopedDatabaseChannels.All | ScopedDatabaseChannels.FileMetadata)) != 0)
            return new(RunStatus.Skipped, ScopedDatabaseInventoryReport.Guidance, [], "DatabaseEvidenceScopeNotApproved");

        var supplied = await read(approval, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        DateTimeOffset acceptedAt = time.GetUtcNow();
        if (acceptedAt < started || acceptedAt >= approval.ExpiresAt)
            return new(RunStatus.Partial, ScopedDatabaseInventoryReport.Guidance, [], "DatabaseEvidenceWindowClosed");

        var result = ScopedDatabaseInventoryReport.Project(approval, supplied, acceptedAt, cancellationToken);
        DateTimeOffset finished = time.GetUtcNow();
        return finished < acceptedAt || finished >= approval.ExpiresAt
            ? new(RunStatus.Partial, ScopedDatabaseInventoryReport.Guidance, [], "DatabaseEvidenceWindowClosed")
            : result;
    }
}
