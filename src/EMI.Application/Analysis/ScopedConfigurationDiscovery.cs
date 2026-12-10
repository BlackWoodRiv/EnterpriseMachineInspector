namespace EMI.Application.Analysis;

/// <summary>One approved opaque root and its remaining marker budget; never contains a path.</summary>
public readonly record struct ConfigurationMetadataProbeRequest(
    Guid Scope, Guid Snapshot, Guid Root, int EntryLimit, DateTimeOffset ExpiresAt);

/// <summary>Metadata returned by an injected provider. No file handles, contents, or inferred installation.</summary>
public sealed record SuppliedConfigurationRootDiscovery(Guid Scope, Guid Snapshot, Guid Root,
    DateTimeOffset CapturedAt, ConfigurationRootEvidenceState State, IReadOnlyList<SuppliedConfigurationSourceMarker> Candidates);

internal static class ScopedConfigurationDiscovery
{
    internal const int MaximumMarkersPerRoot = 256;

    internal static async ValueTask<SuppliedConfigurationOwnershipSnapshot?> DiscoverAsync(
        ApprovedConfigurationOwnershipScope scope,
        Func<ConfigurationMetadataProbeRequest, CancellationToken, ValueTask<SuppliedConfigurationRootDiscovery?>> probe,
        TimeProvider time, CancellationToken token)
    {
        var markers = new List<SuppliedConfigurationSourceMarker>();
        var coverage = new List<SuppliedConfigurationRootCoverage>();
        var started = time.GetUtcNow();
        var lastSample = started;
        foreach (var root in scope.ApprovedRoots)
        {
            token.ThrowIfCancellationRequested();
            var before = time.GetUtcNow();
            if (before < lastSample || before >= scope.ExpiresAt)
                return null;
            int limit = Math.Min(MaximumMarkersPerRoot, ConfigurationSourceOwnership.MaximumClaims - markers.Count);
            if (limit == 0)
            {
                coverage.Add(new(root, before, ConfigurationRootEvidenceState.BudgetExceeded));
                continue;
            }

            var request = new ConfigurationMetadataProbeRequest(scope.Scope, scope.Snapshot, root, limit, scope.ExpiresAt);
            SuppliedConfigurationRootDiscovery? response;
            try
            {
                response = await probe(request, token).ConfigureAwait(false);
            }
            catch (UnauthorizedAccessException)
            {
                response = new(scope.Scope, scope.Snapshot, root, before, ConfigurationRootEvidenceState.AccessDenied, []);
            }
            catch (NotSupportedException)
            {
                response = new(scope.Scope, scope.Snapshot, root, before, ConfigurationRootEvidenceState.Unsupported, []);
            }
            catch (IOException)
            {
                response = new(scope.Scope, scope.Snapshot, root, before, ConfigurationRootEvidenceState.NotCollected, []);
            }
            token.ThrowIfCancellationRequested();
            var after = time.GetUtcNow();
            if (after < before || after >= scope.ExpiresAt)
                return null;
            lastSample = after;

            if (response is null)
            {
                coverage.Add(new(root, after, ConfigurationRootEvidenceState.NotCollected));
                continue;
            }
            var invalid = new SuppliedConfigurationRootCoverage(root, after, ConfigurationRootEvidenceState.Invalid);
            if (response.Scope != scope.Scope || response.Snapshot != scope.Snapshot || response.Root != root ||
                response.CapturedAt < before || response.CapturedAt > after || response.Candidates is null ||
                response.State is not (ConfigurationRootEvidenceState.Enumerated or ConfigurationRootEvidenceState.AccessDenied
                    or ConfigurationRootEvidenceState.Unsupported or ConfigurationRootEvidenceState.NotCollected))
            {
                coverage.Add(invalid);
                continue;
            }
            if (response.State != ConfigurationRootEvidenceState.Enumerated && response.Candidates.Count != 0)
            {
                coverage.Add(invalid);
                continue;
            }
            var captured = response.Candidates.Count > limit ? null : response.Candidates.Take(limit + 1).ToArray();
            if (captured is null || captured.Length > limit)
            {
                coverage.Add(new(root, response.CapturedAt, ConfigurationRootEvidenceState.BudgetExceeded));
                continue;
            }
            if (captured.Any(row => row.Source.RootKey != root || row.Source.SourceKey == Guid.Empty ||
                row.Source.OwnerKey == Guid.Empty || row.CapturedAt < before || row.CapturedAt > response.CapturedAt) ||
                (response.State != ConfigurationRootEvidenceState.Enumerated && captured.Length != 0))
            {
                coverage.Add(invalid);
                continue;
            }
            coverage.Add(new(root, response.CapturedAt, response.State));
            markers.AddRange(captured);
        }
        token.ThrowIfCancellationRequested();
        var completed = time.GetUtcNow();
        if (completed < lastSample || completed >= scope.ExpiresAt)
            return null;
        return new(scope.Scope, scope.Snapshot, completed, [])
        {
            RootEvidence = coverage.AsReadOnly(),
            SourceMarkers = markers.AsReadOnly()
        };
    }
}
