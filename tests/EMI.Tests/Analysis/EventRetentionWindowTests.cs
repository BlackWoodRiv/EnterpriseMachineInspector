using EMI.Application.Analysis;

internal static class EventRetentionWindowTests
{
    internal static void Run(Action<bool, string> check)
    {
        var start = new DateTimeOffset(2026, 12, 9, 8, 0, 0, TimeSpan.Zero);
        var end = start.AddHours(1);
        var requested = new EventUtcInterval(start, end);
        var partial = EventRetentionWindow.Evaluate("fixture-application",
            new(start.ToOffset(TimeSpan.FromHours(-5)), end.ToOffset(TimeSpan.FromHours(2))),
            EventWindowQueryState.Partial, new(start.AddMinutes(5), end.AddMinutes(-5)),
            start.AddMinutes(10).ToOffset(TimeSpan.FromHours(3)));
        check(partial.Requested == requested &&
            partial.Requested.StartUtc.Offset == TimeSpan.Zero &&
            partial.Actual is { } actual && actual.StartUtc == start.AddMinutes(5) &&
            partial.EarliestRetainedUtc?.Offset == TimeSpan.Zero &&
            partial.RetentionBoundary == EventRetentionBoundary.TruncatedStart,
            "Requested, evaluated and retained ranges remain distinct while timestamps normalize to UTC");

        var completed = EventRetentionWindow.Evaluate("fixture-application", requested,
            EventWindowQueryState.Complete, requested);
        check(completed.RetentionBoundary == EventRetentionBoundary.Unknown && completed.Actual == requested,
            "A query can complete without establishing retention information");

        var predated = EventRetentionWindow.Evaluate("fixture-application", requested,
            EventWindowQueryState.Complete, requested, start.AddDays(-1));
        var after = EventRetentionWindow.Evaluate("fixture-application", requested,
            EventWindowQueryState.Complete, requested, end.AddMinutes(1));
        check(predated.RetentionBoundary == EventRetentionBoundary.BeginsAtOrBeforeRequestedStart &&
            after.RetentionBoundary == EventRetentionBoundary.BeginsAfterRequest && after.Actual == requested,
            "Retention metadata does not alter the actual query window or claim event completeness");

        foreach (var state in new[] { EventWindowQueryState.AccessDenied, EventWindowQueryState.Cancelled,
            EventWindowQueryState.Unavailable })
        {
            var skipped = EventRetentionWindow.Evaluate("fixture-application", requested, state);
            check(skipped.QueryState == state && skipped.Actual is null &&
                skipped.EarliestRetainedUtc is null && skipped.RetentionBoundary == EventRetentionBoundary.Unknown &&
                Reject(() => EventRetentionWindow.Evaluate("fixture-application", requested, state, requested)),
                "Non-executed query state stays distinct and cannot fabricate a range: " + state);
        }

        check(Reject(() => EventRetentionWindow.Evaluate("fixture-application", requested,
                EventWindowQueryState.Complete, new(start.AddTicks(1), end))) &&
            Reject(() => EventRetentionWindow.Evaluate("fixture-application", requested,
                EventWindowQueryState.Partial, new(start.AddTicks(-1), end))) &&
            Reject(() => EventRetentionWindow.Evaluate("fixture-application", new(start, start.AddDays(31)),
                EventWindowQueryState.Partial)) &&
            Reject(() => EventRetentionWindow.Evaluate("private/path", requested, EventWindowQueryState.Partial)),
            "Out-of-bounds intervals, falsely complete windows and non-opaque inputs are rejected");
    }

    private static bool Reject(Action operation)
    {
        try { operation(); }
        catch (ArgumentException) { return true; }
        return false;
    }
}
