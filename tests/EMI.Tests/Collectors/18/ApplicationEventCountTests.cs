using EMI.Domain;
using EMI.Infrastructure.Windows.Collectors;

internal static class ApplicationEventCountTests
{
    internal static void Run(Action<bool, string> check)
    {
        var at = new DateTimeOffset(2026, 3, 1, 1, 0, 0, TimeSpan.FromHours(1));
        var now = at;
        var source = new ApprovedApplicationEvents(2, at, () => now);
        check(source.Filter.Contains("Level=2", StringComparison.Ordinal) &&
            source.Filter.Contains(">= '2026-01-30T00:00:00.0000000Z'", StringComparison.Ordinal) &&
            source.Filter.Contains("< '2026-03-01T00:00:00.0000000Z'", StringComparison.Ordinal),
            "Use the same half-open UTC window across month and timezone boundaries.");
        static object? Value(Collection result, string field) =>
            result.Observations.SingleOrDefault(x => x.Field == field)?.Value;
        var empty = source.Count(() => 259, () => false, default);
        check(Value(empty, "observedCount") is 0 && empty.Status == RunStatus.Partial,
            "An exhausted cursor cannot establish full retention.");
        foreach (var (error, expected) in new[] { (5, "AccessDenied"), (15007, "ChannelMissing"),
            (1460, "Timeout"), (15001, "QueryFailed") })
        {
            var failed = source.Count(() => error, () => false, default);
            check(Equals(Value(failed, "queryCoverage"), expected) && Value(failed, "observedCount") is null,
                "Unavailable evidence must not become an observed zero.");
        }
        int calls = 0;
        var partial = source.Count(() => ++calls == 3 ? 5 : 0, () => false, default);
        check(Value(partial, "observedCount") is 2 && partial.ErrorCode == "AccessDenied",
            "A mid-read failure preserves the observed lower bound.");
        var limited = source.Count(() => 0, () => false, default);
        check(Equals(Value(limited, "observedCount"), ApprovedApplicationEvents.Limit) &&
            limited.ErrorCode == "LimitReached", "The row budget is enforced.");
        check(source.Count(() => throw new InvalidOperationException(), () => true, default).ErrorCode == "Timeout",
            "Elapsed budget blocks the next read.");
        bool elapsed = false;
        var late = source.Count(() => { elapsed = true; return 259; }, () => elapsed, default);
        check(late.ErrorCode == "Timeout" && Value(late, "observedCount") is null,
            "An overdue final read cannot establish an empty channel.");
        using var stop = new CancellationTokenSource();
        bool stopped = false;
        try { source.Count(() => { stop.Cancel(); return 259; }, () => false, stop.Token); }
        catch (OperationCanceledException) { stopped = true; }
        check(stopped, "A cancellation during the final read wins over exhaustion.");
        var expired = source.Count(() => { now = at.AddMinutes(2); return 259; }, () => false, default);
        check(expired.ErrorCode == "ApprovalExpired" && Value(expired, "observedCount") is null,
            "An expired final read cannot publish a zero count.");
        check(source.Count(() => throw new InvalidOperationException(), () => false, default).Status == RunStatus.Skipped,
            "Expired approvals cannot read events.");
        bool cancelled = false;
        try { source.Count(() => 0, () => false, new CancellationToken(true)); }
        catch (OperationCanceledException) { cancelled = true; }
        check(cancelled, "Cancellation wins before opening the next record.");
    }
}
