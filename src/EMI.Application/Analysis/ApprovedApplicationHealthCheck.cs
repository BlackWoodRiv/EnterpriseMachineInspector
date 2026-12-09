using EMI.Domain;

namespace EMI.Application.Analysis;

public enum ApprovedAppProbeOutcome { Passed, Failed, Unavailable }
public sealed record AppProbeGrant(Guid Scope, Guid Target, DateTimeOffset ExpiresAt, TimeSpan Timeout);
public sealed record ScopedAppErrorWindow(Guid Scope, Guid Target, DateTimeOffset From, DateTimeOffset To,
    long? Errors, long? Critical, bool Complete);

/// <summary>One approved opaque target and cancellation token. There is no address, credential, or default network transport.</summary>
public delegate Task<ApprovedAppProbeOutcome> ApprovedAppFixtureProbe(Guid opaqueTarget, CancellationToken token);

public static class ApprovedApplicationHealthCheck
{
    private static readonly TimeSpan MaximumTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan MaximumWindow = TimeSpan.FromDays(1);
    private const string ScopeText = "Supplied application error trends and separately approved bounded check evidence. A failed or passed check does not establish cause, availability of other routes, or site health.";

    public static async Task<Collection> ProjectAsync(Guid approvedScope, Guid target, DateTimeOffset asOf,
        ScopedAppErrorWindow? baseline, ScopedAppErrorWindow? current, AppProbeGrant? grant,
        ApprovedAppFixtureProbe? probe, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (approvedScope == Guid.Empty || target == Guid.Empty || asOf == default)
            return new(RunStatus.Partial, ScopeText, [], "ApplicationHealthScopeNotApproved");
        var at = asOf.ToUniversalTime();
        var probeAt = DateTimeOffset.UtcNow;
        const string entity = "application.approvedHealth";
        const string trendSource = "Supplied matched application error windows";
        const string probeSource = "Separately authorized supplied read-only fixture probe";
        var rows = new List<Observation>();

        string trend = "MissingEvidence";
        long? before = null, after = null;
        if (baseline is not null && current is not null)
        {
            if (baseline.Scope != approvedScope || current.Scope != approvedScope ||
                baseline.Target != target || current.Target != target)
                trend = "ScopeMismatch";
            else if (!ValidWindow(baseline) || !ValidWindow(current) || baseline.To != current.From ||
                baseline.To - baseline.From != current.To - current.From || current.To > asOf)
                trend = "InvalidWindow";
            else if (baseline.Complete && current.Complete && baseline.Errors is long be &&
                baseline.Critical is long bc && current.Errors is long ce && current.Critical is long cc)
            {
                if (be < 0 || bc < 0 || ce < 0 || cc < 0 || be > long.MaxValue - bc || ce > long.MaxValue - cc)
                    trend = "InvalidCounts";
                else
                {
                    trend = "Compared";
                    before = be + bc;
                    after = ce + cc;
                }
            }
        }
        Add("trendCoverage", trend, trendSource, "Inferred");
        Add("baselineErrorAndCriticalCount", before, trendSource, "Inferred");
        Add("currentErrorAndCriticalCount", after, trendSource, "Inferred");
        Add("errorAndCriticalCountChange", after - before, trendSource, "Inferred");

        string outcome = "NotApproved";
        probeAt = DateTimeOffset.UtcNow;
        if (grant is not null && grant.Scope == approvedScope && grant.Target == target)
        {
            if (grant.Timeout < TimeSpan.FromMilliseconds(1) || grant.Timeout > MaximumTimeout ||
                grant.ExpiresAt <= probeAt || grant.ExpiresAt - probeAt < grant.Timeout)
                outcome = "InvalidOrExpiredGrant";
            else if (probe is null)
                outcome = "NoTransport";
            else
                outcome = await RunProbeAsync(probe, target, grant.Timeout, cancellationToken).ConfigureAwait(false);
        }
        bool observed = outcome is "Passed" or "Failed";
        Add("approvedCheckOutcome", outcome, probeSource, observed ? "Observed" : "Inferred");
        bool contemporaneous = observed && current is not null &&
            (probeAt - current.To).Duration() <= TimeSpan.FromMinutes(5);
        Add("interpretation", trend == "Compared" && contemporaneous ? "SameApprovedScopeNoCausality" : "IndependentCoverage",
            trendSource, "Inferred");
        return new(trend == "Compared" && observed ? RunStatus.Success : RunStatus.Partial, ScopeText, rows.AsReadOnly());

        void Add(string field, object? value, string source, string type) =>
            rows.Add(new(entity, field, value, source, source == probeSource ? probeAt : at, ValueStatus: value is null ? "NotCollected" : "Present",
                EvidenceType: type, Classification: DataClassification.Restricted));
    }

    private static bool ValidWindow(ScopedAppErrorWindow window) =>
        window.From != default && window.From < window.To && window.To - window.From <= MaximumWindow;

    private static async Task<string> RunProbeAsync(ApprovedAppFixtureProbe probe, Guid target, TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        using var operation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var token = operation.Token;
        operation.CancelAfter(timeout);
        Task<ApprovedAppProbeOutcome> task = Task.Run(async () =>
        {
            token.ThrowIfCancellationRequested();
            return await probe(target, token).ConfigureAwait(false);
        });
        _ = task.ContinueWith(static faulted => _ = faulted.Exception, CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
        try
        {
            var outcome = await task.WaitAsync(timeout, cancellationToken).ConfigureAwait(false);
            if (token.IsCancellationRequested)
            {
                cancellationToken.ThrowIfCancellationRequested();
                return "TimedOut";
            }
            return Enum.IsDefined(outcome) ? outcome.ToString() : "Unavailable";
        }
        catch (TimeoutException)
        {
            _ = operation.CancelAsync();
            cancellationToken.ThrowIfCancellationRequested();
            return "TimedOut";
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return token.IsCancellationRequested ? "TimedOut" : "Unavailable";
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            return "Unavailable";
        }
    }
}
