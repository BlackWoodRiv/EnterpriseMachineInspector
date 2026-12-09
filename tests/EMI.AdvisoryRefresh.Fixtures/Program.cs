using EMI.Application.Analysis;
using EMI.Domain;

int checks = 0;
void Check(bool pass, string message)
{
    if (!pass) throw new InvalidOperationException(message);
    checks++;
}

const string identity = "fixture-feed";
const string label = "Fixture vendor notes";
var now = DateTimeOffset.UnixEpoch.AddDays(10);
var clock = new MovableClock { UtcNow = now };
var scan = Guid.NewGuid();
var advisory = new SecurityAdvisory("FIXTURE-REFRESH-1", "Fixture.Package", new(new(1, 0, 0, 0), new(1, 5, 0, 0)),
    AdvisorySeverity.Low, label, null);
var current = new AdvisoryRefreshSnapshot(AdvisoryDatabase.Create(now.AddDays(-1), [advisory]),
    new(identity, label, now.AddDays(-2), now.AddDays(-1), 1));
var authoritativeRows = new List<SecurityAdvisory> { advisory with { AdvisoryId = "FIXTURE-REFRESH-2" } };
var goodBatch = new AdvisoryRefreshBatch(identity, now.AddHours(-2), now.AddMinutes(-1), authoritativeRows);
var approval = new OperationApproval(Guid.NewGuid(), new(scan, "34", ScopedOperation.OnlineAdvisory, identity),
    new(OperationBudgetUnit.Items, 2), now.AddMinutes(-1), now.AddMinutes(2));
int calls = 0, seenLimit = 0;
var feed = new SuppliedAdvisoryFeed(identity, label, (limit, _) =>
{
    calls++;
    seenLimit = limit;
    return Task.FromResult<AdvisoryRefreshBatch?>(goodBatch);
});
Task<AdvisoryRefreshResult> Refresh(bool requested, OperationApproval? consent, SuppliedAdvisoryFeed source,
    int maximum = 2, CancellationToken cancellation = default) =>
    ApprovedAdvisoryRefresh.TryRefreshAsync(current, requested, scan, source, maximum, consent, clock, cancellation);

var offline = await Refresh(false, approval, feed);
Check(offline.Status == AdvisoryRefreshStatus.OfflineOnly && ReferenceEquals(offline.Snapshot, current) &&
    calls == 0, "Default offline evaluation never uses even an available approved callback.");
var unapproved = await Refresh(true, null, feed);
Check(unapproved is { Status: AdvisoryRefreshStatus.ConsentDenied, ConsentDecision: OperationConsentResult.RequiresConsent } &&
    calls == 0, "No approved source call occurs without trusted consent.");
Check((await Refresh(true, approval with { Scope = approval.Scope with { ResourceId = "other-fixture" } }, feed)).ConsentDecision ==
    OperationConsentResult.ScopeMismatch && (await Refresh(true, approval, feed, 3)).ConsentDecision ==
    OperationConsentResult.BudgetExceeded && calls == 0, "Source identity and budget are checked before the callback.");
Check((await Refresh(true, approval, feed with { SourceIdentity = "https://fixture.invalid" })).Status ==
    AdvisoryRefreshStatus.InvalidRequest && (await Refresh(true, approval, feed, 0)).Status ==
    AdvisoryRefreshStatus.InvalidRequest && calls == 0, "Only canonical opaque source identities and positive bounds are accepted.");
var refreshed = await Refresh(true, approval, feed);
Check(refreshed is { Status: AdvisoryRefreshStatus.Refreshed, ConsentDecision: OperationConsentResult.Approved } &&
    calls == 1 && seenLimit == 2 && refreshed.Snapshot.Provenance is
    { SourceIdentity: identity, SourceLabel: label, AdvisoryCount: 1 } proven &&
    proven.PublishedAtUtc == goodBatch.PublishedAt && proven.RetrievedAtUtc == goodBatch.RetrievedAt,
    "The exactly authorized fixture applies one evidence snapshot with preserved source and UTC provenance.");
authoritativeRows.Clear();
Check(refreshed.Snapshot.Database.Advisories.Single().AdvisoryId == "FIXTURE-REFRESH-2" &&
    current.Database.Advisories.Single().AdvisoryId == "FIXTURE-REFRESH-1",
    "A validated refresh is immutable and never mutates the previous offline snapshot.");

SuppliedAdvisoryFeed With(AdvisoryRefreshBatch batch) => feed with { Read = (_, _) => Task.FromResult<AdvisoryRefreshBatch?>(batch) };
var expiredProvenance = goodBatch with { PublishedAt = now.AddDays(-3), Rows = [advisory] };
var wrongSource = await Refresh(true, approval, With(goodBatch with { SourceIdentity = "fixture-wrong", Rows = [advisory] }));
Check(wrongSource.Status == AdvisoryRefreshStatus.InvalidEvidence && ReferenceEquals(wrongSource.Snapshot, current) &&
    (await Refresh(true, approval, With(goodBatch with { Rows = [advisory with { Source = "Wrong label" }] }))).Status ==
    AdvisoryRefreshStatus.InvalidEvidence, "Returned batch and per-row source substitutions cannot replace the cache.");
Check((await Refresh(true, approval, With(expiredProvenance))).Status == AdvisoryRefreshStatus.InvalidEvidence &&
    (await Refresh(true, approval, With(goodBatch with { RetrievedAt = now.AddTicks(1), Rows = [advisory] }))).Status ==
    AdvisoryRefreshStatus.InvalidEvidence, "Regressed provenance and future retrieval time fail closed.");
Check((await Refresh(true, approval, With(goodBatch with { Rows = [advisory, advisory, advisory] }))).Status ==
    AdvisoryRefreshStatus.InvalidEvidence && (await Refresh(true, approval, With(goodBatch with { Rows = [advisory, advisory] }))).Status ==
    AdvisoryRefreshStatus.InvalidEvidence, "Over-budget and malformed duplicate batches do not change the cache.");

var expired = await Refresh(true, approval, feed with { Read = (_, _) =>
{
    clock.UtcNow = approval.ExpiresAt;
    return Task.FromResult<AdvisoryRefreshBatch?>(goodBatch with { Rows = [advisory] });
} });
clock.UtcNow = now;
Check(expired is { Status: AdvisoryRefreshStatus.ConsentDenied, ConsentDecision: OperationConsentResult.OutsideApprovalWindow } &&
    ReferenceEquals(expired.Snapshot, current), "Consent expiry during acquisition cannot publish a replacement.");
var unavailable = await Refresh(true, approval, feed with { Read = (_, _) => throw new IOException("Synthetic private transport detail.") });
Check(unavailable.Status == AdvisoryRefreshStatus.SourceUnavailable && ReferenceEquals(unavailable.Snapshot, current),
    "Source errors are reported without discarding the previous evidence or forwarding details.");

using var cancellation = new CancellationTokenSource();
try
{
    await Refresh(true, approval, feed with { Read = (_, _) =>
    {
        cancellation.Cancel();
        return Task.FromResult<AdvisoryRefreshBatch?>(goodBatch with { Rows = [advisory] });
    } }, cancellation: cancellation.Token);
    throw new InvalidOperationException("Cancellation must propagate instead of applying the batch.");
}
catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
{
    Check(true, "Caller cancellation prevents applying the returned snapshot.");
}
Console.WriteLine($"Approved offline-by-default advisory refresh fixture: {checks} checks passed.");

internal sealed class MovableClock : TimeProvider
{
    public DateTimeOffset UtcNow { get; set; }
    public override DateTimeOffset GetUtcNow() => UtcNow;
}
