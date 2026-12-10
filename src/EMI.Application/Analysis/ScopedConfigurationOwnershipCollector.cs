using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

public sealed record ApprovedConfigurationOwnershipScope(Guid Scope, Guid Snapshot, DateTimeOffset StartsAt,
    DateTimeOffset ExpiresAt, IReadOnlyList<Guid> ApprovedRoots);
public sealed record SuppliedConfigurationOwnershipSnapshot(Guid Scope, Guid Snapshot, DateTimeOffset CapturedAt,
    IReadOnlyList<TypedConfigurationSourceClaim> Claims)
{
    public IReadOnlyList<SuppliedConfigurationRootCoverage>? RootEvidence { get; init; }
}

public enum ConfigurationRootEvidenceState { Enumerated, AccessDenied, Unsupported, NotCollected }

/// <summary>Independent coverage assertion from the supplied snapshot, not an EMI filesystem observation.</summary>
public readonly record struct SuppliedConfigurationRootCoverage(Guid Root, DateTimeOffset CapturedAt,
    ConfigurationRootEvidenceState State);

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
        AddRootCoverage(supplied.RootEvidence, allowed, supplied.CapturedAt, claims, rows, cancellationToken);
        return new(RunStatus.Partial, Summary, rows.AsReadOnly(), projection.ErrorCode);
    }

    private static void AddRootCoverage(IReadOnlyList<SuppliedConfigurationRootCoverage>? supplied,
        ApprovedConfigurationOwnershipScope scope, DateTimeOffset asOf, TypedConfigurationSourceClaim[] claims,
        List<Observation> rows, CancellationToken cancellationToken)
    {
        if (supplied is null)
            return;

        int limit = ConfigurationSourceOwnership.MaximumClaims;
        var captured = supplied.Count > limit ? null : supplied.Take(limit + 1).ToArray();
        if (captured is null || captured.Length > limit)
        {
            Add("configuration.ownership", "rootEvidence", "OutsideSourceBudget");
            return;
        }

        var approvedRoots = scope.ApprovedRoots.ToHashSet();
        var inScope = captured.Where(item => approvedRoots.Contains(item.Root)).ToLookup(item => item.Root);
        int foreign = captured.Length - inScope.Sum(group => group.Count());
        if (foreign > 0)
            Add("configuration.ownership", "excludedRootCoverageCount", foreign);

        var perRootClaims = claims.ToLookup(claim => claim.Source.RootKey);
        for (int i = 0; i < scope.ApprovedRoots.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var root = scope.ApprovedRoots[i];
            var candidates = inScope[root].ToArray();
            var rootClaims = perRootClaims[root];
            bool hasAnyClaim = rootClaims.Any();
            bool hasInvalidClaim = rootClaims.Any(claim => claim.Source.SourceKey == Guid.Empty ||
                claim.Source.OwnerKey == Guid.Empty || !Enum.IsDefined(claim.Family));
            string state;
            if (candidates.Length == 0)
                state = "NotCollected";
            else if (candidates.Any(item => item.CapturedAt < scope.StartsAt || item.CapturedAt > asOf ||
                !Enum.IsDefined(item.State)))
                state = "InvalidRootEvidence";
            else if (candidates.Select(item => item.State).Distinct().Take(2).Count() != 1)
                state = "ConflictingRootEvidence";
            else
                state = candidates[0].State switch
                {
                    ConfigurationRootEvidenceState.Enumerated when hasInvalidClaim => "IncompleteSourceClaims",
                    ConfigurationRootEvidenceState.Enumerated when hasAnyClaim => "SourcesReported",
                    ConfigurationRootEvidenceState.Enumerated => "NoSourcesReported",
                    ConfigurationRootEvidenceState.AccessDenied => "NotAccessible",
                    ConfigurationRootEvidenceState.Unsupported => "NotSupported",
                    _ => "NotCollected"
                };
            string entity = FormattableString.Invariant($"configuration.reportRoot.{i + 1}");
            Add(entity, "rootEvidence", state);
        }

        void Add(string entity, string field, object value) =>
            rows.Add(new(entity, field, value, "Independent supplied configuration-root coverage", asOf.ToUniversalTime(),
                EvidenceType: "Inferred", Classification: DataClassification.Restricted));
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
