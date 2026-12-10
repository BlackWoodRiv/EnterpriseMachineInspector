using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

public sealed record ApprovedTaskFolderScope(Guid Scope, Guid Snapshot, DateTimeOffset StartsAt,
    DateTimeOffset ExpiresAt, IReadOnlyList<Guid> ApprovedRoots, int MaximumDepth);
public sealed record SuppliedTaskFolderSnapshot(Guid Scope, Guid Snapshot, DateTimeOffset CapturedAt,
    IReadOnlyList<TaskFolderClaim> Claims);

/// <summary>Uses the supplied folder projector in the standard report. Never opens Task Scheduler.</summary>
public sealed class ScopedTaskFolderCollector(ApprovedTaskFolderScope? approval,
    Func<ApprovedTaskFolderScope, CancellationToken, ValueTask<SuppliedTaskFolderSnapshot?>> provider,
    TimeProvider clock) : ICollector
{
    private const int MaximumRoots = 32, MaximumDepth = 16, MaximumClaims = 1024;
    private const string Summary = "Approved supplied task folder coverage only. No native scheduler access or task activation.";
    private readonly ApprovedTaskFolderScope? scope = Freeze(approval);
    private readonly Func<ApprovedTaskFolderScope, CancellationToken, ValueTask<SuppliedTaskFolderSnapshot?>> read =
        provider ?? throw new ArgumentNullException(nameof(provider));
    private readonly TimeProvider time = clock ?? throw new ArgumentNullException(nameof(clock));

    public CollectorDescriptor Descriptor { get; } = new("20", "Scheduled tasks");

    /// <summary>Traverses explicitly adopted folder relationships with an injected metadata-only provider.</summary>
    public static ScopedTaskFolderCollector ForDiscovery(ApprovedTaskFolderScope? approval,
        IReadOnlyList<ApprovedTaskFolderEdge> approvedEdges,
        Func<TaskFolderDiscoveryRequest, CancellationToken, ValueTask<SuppliedTaskFolderDiscovery?>> probe,
        TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(approvedEdges);
        ArgumentNullException.ThrowIfNull(probe);
        ArgumentNullException.ThrowIfNull(clock);
        if (approvedEdges.Count >= ScopedTaskFolderDiscovery.MaximumFolders)
            return new(null, (_, _) => ValueTask.FromResult<SuppliedTaskFolderSnapshot?>(null), clock);
        var edges = approvedEdges.Take(ScopedTaskFolderDiscovery.MaximumFolders).ToArray();
        if (edges.Length != approvedEdges.Count)
            return new(null, (_, _) => ValueTask.FromResult<SuppliedTaskFolderSnapshot?>(null), clock);
        return new(approval,
            (allowed, token) => ScopedTaskFolderDiscovery.DiscoverAsync(allowed, edges, probe, clock, token), clock);
    }

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var started = time.GetUtcNow();
        if (scope is not { } allowed || started < allowed.StartsAt || started >= allowed.ExpiresAt)
            return new(RunStatus.Skipped, Summary, [], "TaskFolderScopeNotApproved");
        var supplied = await read(allowed, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        var now = time.GetUtcNow();
        if (now < started || now >= allowed.ExpiresAt)
            return Partial("TaskFolderScopeExpired");
        if (supplied is null)
            return Partial("TaskFolderEvidenceNotCollected");
        if (supplied.Scope != allowed.Scope || supplied.Snapshot != allowed.Snapshot ||
            supplied.CapturedAt < allowed.StartsAt || supplied.CapturedAt > now)
            return Partial("TaskFolderSnapshotMismatch");
        if (supplied.Claims is null || supplied.Claims.Count > MaximumClaims)
            return Partial("TaskFolderEvidenceLimitExceeded");
        var claims = supplied.Claims.Take(MaximumClaims + 1).ToArray();
        if (claims.Length > MaximumClaims)
            return Partial("TaskFolderEvidenceLimitExceeded");
        cancellationToken.ThrowIfCancellationRequested();

        var projected = ScopedTaskFolderEvidence.Project(allowed.ApprovedRoots, claims, allowed.MaximumDepth,
            supplied.CapturedAt);
        return new(RunStatus.Partial, Summary, projected.Observations, projected.ErrorCode);
    }

    private static Collection Partial(string code) => new(RunStatus.Partial, Summary, [], code);

    private static ApprovedTaskFolderScope? Freeze(ApprovedTaskFolderScope? value)
    {
        if (value is null || value.Scope == Guid.Empty || value.Snapshot == Guid.Empty || value.StartsAt == default ||
            value.ExpiresAt <= value.StartsAt || value.ApprovedRoots is not { Count: > 0 } ||
            value.ApprovedRoots.Count > MaximumRoots || value.MaximumDepth is < 0 or > MaximumDepth)
            return null;
        var roots = value.ApprovedRoots.Take(MaximumRoots + 1).ToArray();
        if (roots.Length != value.ApprovedRoots.Count || roots.Contains(Guid.Empty) ||
            roots.Distinct().Count() != roots.Length)
            return null;
        return value with { ApprovedRoots = Array.AsReadOnly(roots) };
    }
}
