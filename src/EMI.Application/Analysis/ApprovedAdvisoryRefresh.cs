using System.Security;
using EMI.Domain;

namespace EMI.Application.Analysis;

public enum AdvisoryRefreshStatus
{
    OfflineOnly, InvalidRequest, ConsentDenied, SourceUnavailable, TimedOut, InvalidEvidence, Refreshed
}

public sealed record AdvisoryRefreshProvenance(string SourceIdentity, string SourceLabel,
    DateTimeOffset PublishedAtUtc, DateTimeOffset RetrievedAtUtc, int AdvisoryCount);

public sealed record AdvisoryRefreshSnapshot(AdvisoryDatabase Database, AdvisoryRefreshProvenance? Provenance = null);

public sealed record AdvisoryRefreshBatch(string SourceIdentity, DateTimeOffset PublishedAt,
    DateTimeOffset RetrievedAt, IReadOnlyList<SecurityAdvisory> Rows);

/// <summary>
/// An externally configured source with a canonical opaque identity. The callback must obey the
/// supplied item budget and cancellation token. No concrete network adapter is registered here.
/// </summary>
public sealed record SuppliedAdvisoryFeed(string SourceIdentity, string SourceLabel,
    Func<int, CancellationToken, Task<AdvisoryRefreshBatch?>> Read);

public sealed record AdvisoryRefreshResult(AdvisoryRefreshStatus Status, AdvisoryRefreshSnapshot Snapshot,
    OperationConsentResult? ConsentDecision = null);

/// <summary>Preserves the offline snapshot unless a separate, explicitly authorized refresh fully validates.</summary>
public static class ApprovedAdvisoryRefresh
{
    public static readonly TimeSpan MaximumReadTime = TimeSpan.FromSeconds(15);

    public static async Task<AdvisoryRefreshResult> TryRefreshAsync(
        AdvisoryRefreshSnapshot current, bool refreshRequested, Guid scanId, SuppliedAdvisoryFeed? source,
        int maximumRows, OperationApproval? trustedApproval, TimeProvider clock, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(current);
        ArgumentNullException.ThrowIfNull(clock);
        cancellationToken.ThrowIfCancellationRequested();
        AdvisoryRefreshResult Keep(AdvisoryRefreshStatus status, OperationConsentResult? decision = null) =>
            new(status, current, decision);

        if (!refreshRequested)
            return Keep(AdvisoryRefreshStatus.OfflineOnly);
        if (source is null || !ValidIdentity(source.SourceIdentity) || source.Read is null ||
            string.IsNullOrWhiteSpace(source.SourceLabel) || source.SourceLabel.Length > AdvisoryDatabase.MaxSourceLength ||
            !string.Equals(source.SourceLabel, source.SourceLabel.Trim(), StringComparison.Ordinal) ||
            maximumRows is < 1 or > AdvisoryDatabase.MaxAdvisories || scanId == Guid.Empty)
            return Keep(AdvisoryRefreshStatus.InvalidRequest);

        var request = new OperationRequest(new(scanId, "34", ScopedOperation.OnlineAdvisory, source.SourceIdentity),
            new(OperationBudgetUnit.Items, maximumRows));
        var authorizedAt = clock.GetUtcNow();
        var decision = OperationConsentEvaluator.Evaluate(request, trustedApproval, authorizedAt);
        if (decision != OperationConsentResult.Approved)
            return Keep(AdvisoryRefreshStatus.ConsentDenied, decision);

        var authorizationRemaining = trustedApproval!.ExpiresAt - authorizedAt;
        using var deadline = new CancellationTokenSource(authorizationRemaining < MaximumReadTime
            ? authorizationRemaining : MaximumReadTime, clock);
        using var operation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, deadline.Token);
        AdvisoryRefreshBatch? batch;
        try
        {
            operation.Token.ThrowIfCancellationRequested();
            batch = await source.Read(maximumRows, operation.Token).WaitAsync(operation.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && deadline.IsCancellationRequested)
        {
            var after = OperationConsentEvaluator.Evaluate(request, trustedApproval, clock.GetUtcNow());
            return after == OperationConsentResult.Approved
                ? Keep(AdvisoryRefreshStatus.TimedOut, after) : Keep(AdvisoryRefreshStatus.ConsentDenied, after);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Keep(AdvisoryRefreshStatus.SourceUnavailable, decision);
        }
        cancellationToken.ThrowIfCancellationRequested();
        var observedAt = clock.GetUtcNow();
        decision = OperationConsentEvaluator.Evaluate(request, trustedApproval, observedAt);
        if (decision != OperationConsentResult.Approved)
            return Keep(AdvisoryRefreshStatus.ConsentDenied, decision);
        if (deadline.IsCancellationRequested)
            return Keep(AdvisoryRefreshStatus.TimedOut, decision);

        if (batch is null)
            return Keep(AdvisoryRefreshStatus.SourceUnavailable, decision);
        if (batch.SourceIdentity != source.SourceIdentity || batch.PublishedAt == default ||
            batch.PublishedAt > batch.RetrievedAt || batch.RetrievedAt > observedAt ||
            batch.RetrievedAt <= current.Database.RetrievedAtUtc ||
            (current.Provenance is { } prior && prior.SourceIdentity == source.SourceIdentity && batch.PublishedAt < prior.PublishedAtUtc) ||
            batch.Rows is null || batch.Rows.Count > maximumRows)
            return Keep(AdvisoryRefreshStatus.InvalidEvidence, decision);

        var rows = new List<SecurityAdvisory>();
        foreach (var row in batch.Rows)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (rows.Count == maximumRows || row is null || row.Source != source.SourceLabel)
                return Keep(AdvisoryRefreshStatus.InvalidEvidence, decision);
            rows.Add(row);
        }
        try
        {
            var database = AdvisoryDatabase.Create(batch.RetrievedAt, rows);
            cancellationToken.ThrowIfCancellationRequested();
            decision = OperationConsentEvaluator.Evaluate(request, trustedApproval, clock.GetUtcNow());
            if (decision != OperationConsentResult.Approved)
                return Keep(AdvisoryRefreshStatus.ConsentDenied, decision);
            if (deadline.IsCancellationRequested)
                return Keep(AdvisoryRefreshStatus.TimedOut, decision);

            return new(AdvisoryRefreshStatus.Refreshed, new(database,
                new(source.SourceIdentity, source.SourceLabel, batch.PublishedAt.ToUniversalTime(),
                    batch.RetrievedAt.ToUniversalTime(), database.Advisories.Count)), decision);
        }
        catch (ArgumentException)
        {
            return Keep(AdvisoryRefreshStatus.InvalidEvidence, decision);
        }
    }

    private static bool ValidIdentity(string? identity) => identity is { Length: > 0 and <= 64 } &&
        char.IsAsciiLetterOrDigit(identity[0]) &&
        identity.All(character => char.IsAsciiLetterOrDigit(character) || character is '-' or '_' or '.');
}
