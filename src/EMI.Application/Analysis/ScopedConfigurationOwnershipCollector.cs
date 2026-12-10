using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

public sealed record ApprovedConfigurationOwnershipScope(Guid Scope, Guid Snapshot, DateTimeOffset StartsAt,
    DateTimeOffset ExpiresAt, IReadOnlyList<Guid> ApprovedRoots);
public sealed record SuppliedConfigurationOwnershipSnapshot(Guid Scope, Guid Snapshot, DateTimeOffset CapturedAt,
    IReadOnlyList<TypedConfigurationSourceClaim> Claims);

/// <summary>Projects already supplied typed configuration-source ownership with report-local labels only.
/// No configuration source, key, value, path, or account is read.</summary>
public sealed class ScopedConfigurationOwnershipCollector(ApprovedConfigurationOwnershipScope? approval,
    Func<ApprovedConfigurationOwnershipScope, CancellationToken, ValueTask<SuppliedConfigurationOwnershipSnapshot?>> provider,
    TimeProvider clock) : ICollector
{
    private const string Summary = "Approved supplied configuration-source ownership only. No configuration discovery or content access.";
    private const string SourcePrefix = "configuration.ownership/";
    private readonly ApprovedConfigurationOwnershipScope? scope = Freeze(approval);
    private readonly Func<ApprovedConfigurationOwnershipScope, CancellationToken, ValueTask<SuppliedConfigurationOwnershipSnapshot?>> read =
        provider ?? throw new ArgumentNullException(nameof(provider));
    private readonly TimeProvider time = clock ?? throw new ArgumentNullException(nameof(clock));

    public CollectorDescriptor Descriptor { get; } = new("13", "Application configuration");

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var started = time.GetUtcNow();
        if (scope is not { } allowed || started < allowed.StartsAt || started >= allowed.ExpiresAt)
            return new(RunStatus.Skipped, Summary, [], "ConfigurationOwnershipScopeNotApproved");
        var supplied = await read(allowed, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        var now = time.GetUtcNow();
        if (now < started || now >= allowed.ExpiresAt)
            return Partial("ConfigurationOwnershipScopeExpired");
        if (supplied is null)
            return Partial("ConfigurationOwnershipNotCollected");
        if (supplied.Scope != allowed.Scope || supplied.Snapshot != allowed.Snapshot ||
            supplied.CapturedAt < allowed.StartsAt || supplied.CapturedAt > now)
            return Partial("ConfigurationOwnershipSnapshotMismatch");

        int limit = ConfigurationSourceOwnership.MaximumClaims;
        if (supplied.Claims is null || supplied.Claims.Count > limit)
            return Partial("ConfigurationOwnershipLimitExceeded");
        var claims = supplied.Claims.Take(limit + 1).ToArray();
        if (claims.Length > limit)
            return Partial("ConfigurationOwnershipLimitExceeded");
        cancellationToken.ThrowIfCancellationRequested();

        var projection = ConfigurationSourceOwnership.Project(allowed.ApprovedRoots, claims, supplied.CapturedAt);
        var sourceLabels = new Dictionary<string, string>(StringComparer.Ordinal);
        var ownerLabels = new Dictionary<string, string>(StringComparer.Ordinal);
        var rows = new List<Observation>(projection.Observations.Count);
        foreach (var row in projection.Observations)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string entity = row.Entity.StartsWith(SourcePrefix, StringComparison.Ordinal)
                ? Label(sourceLabels, row.Entity, "configuration.reportSource.")
                : row.Entity;
            rows.Add(row.Field == "opaqueOwnerReference" ? row with
            {
                Entity = entity, Field = "reportOwner",
                Value = row.Value is string { Length: > 0 } owner ? Label(ownerLabels, owner, "Owner ") : null
            } : row with { Entity = entity });
        }
        return new(RunStatus.Partial, Summary, rows.AsReadOnly(), projection.ErrorCode);
    }

    private static string Label(Dictionary<string, string> labels, string internalReference, string prefix)
    {
        if (!labels.TryGetValue(internalReference, out var label))
        {
            label = FormattableString.Invariant($"{prefix}{labels.Count + 1}");
            labels.Add(internalReference, label);
        }
        return label;
    }

    private static Collection Partial(string code) => new(RunStatus.Partial, Summary, [], code);

    private static ApprovedConfigurationOwnershipScope? Freeze(ApprovedConfigurationOwnershipScope? value)
    {
        int limit = ConfigurationSourceOwnership.MaximumRoots;
        if (value is null || value.Scope == Guid.Empty || value.Snapshot == Guid.Empty || value.StartsAt == default ||
            value.ExpiresAt <= value.StartsAt || value.ApprovedRoots is not { Count: > 0 } || value.ApprovedRoots.Count > limit)
            return null;
        var roots = value.ApprovedRoots.Take(limit + 1).ToArray();
        if (roots.Length != value.ApprovedRoots.Count || roots.Contains(Guid.Empty) ||
            roots.Distinct().Count() != roots.Length)
            return null;
        return value with { ApprovedRoots = Array.AsReadOnly(roots) };
    }
}
