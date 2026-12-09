using EMI.Application.Analysis;

internal static class EventRetentionWindowTests
{
    internal static void Run(Action<bool, string> check)
    {
        var start = new DateTimeOffset(2026, 12, 9, 8, 0, 0, TimeSpan.Zero);
        var end = start.AddHours(1);
        CheckQueryFilter(check, start, end);
        CheckRecordProjection(check, start);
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

    private static void CheckQueryFilter(Action<bool, string> check, DateTimeOffset start, DateTimeOffset end)
    {
        const WindowsEventLevels selected = WindowsEventLevels.Error | WindowsEventLevels.Warning;
        var filter = WindowsEventQueryFilter.Build(
            new(start.ToOffset(TimeSpan.FromHours(-5)), end.ToOffset(TimeSpan.FromHours(2))), selected);
        check(filter == "*[System[(Level = 2 or Level = 3) and TimeCreated[@SystemTime >= '2026-12-09T08:00:00.0000000Z' and @SystemTime < '2026-12-09T09:00:00.0000000Z']]]",
            "Window predicates preserve exact half-open UTC endpoints and explicitly selected levels");
        var oneTick = WindowsEventQueryFilter.Build(new(start, start.AddTicks(1)), WindowsEventLevels.LogAlways);
        check(oneTick.Contains("Level = 0", StringComparison.Ordinal) &&
            oneTick.Contains("08:00:00.0000001Z", StringComparison.Ordinal),
            "An explicitly selected level zero and seven-digit timestamp precision are retained");
        var longest = WindowsEventQueryFilter.Build(new(start, start.AddDays(EventRetentionWindow.MaxDays)),
            WindowsEventLevels.Critical | WindowsEventLevels.Information | WindowsEventLevels.Verbose);
        check(longest.Contains("(Level = 1 or Level = 4 or Level = 5)", StringComparison.Ordinal),
            "The exact maximum window is accepted and a noncontiguous selection excludes unselected levels");
        check(Reject(() => WindowsEventQueryFilter.Build(new(start, end), 0)) &&
            Reject(() => WindowsEventQueryFilter.Build(new(start, end), selected | (WindowsEventLevels)64)) &&
            Reject(() => WindowsEventQueryFilter.Build(new(start, end), (WindowsEventLevels)(-1))),
            "Empty, unknown and negative level masks are rejected rather than broadening the query");
        check(Reject(() => WindowsEventQueryFilter.Build(default, selected)) &&
            Reject(() => WindowsEventQueryFilter.Build(new(start, start), selected)) &&
            Reject(() => WindowsEventQueryFilter.Build(new(end, start), selected)) &&
            Reject(() => WindowsEventQueryFilter.Build(new(start,
                start.AddDays(EventRetentionWindow.MaxDays).AddTicks(1)), selected)),
            "Uninitialized, zero, reversed and over-budget query windows are rejected");
    }

    private static void CheckRecordProjection(Action<bool, string> check, DateTimeOffset start)
    {
        var input = new WindowsEventRecordFields(2001, 301, 3, start.ToOffset(TimeSpan.FromHours(-4)));
        var expected = input with { Created = start };
        var without = WindowsEventRecordProjection.Project(input);
        check(without.Fields == expected && without.Fields.Created.Offset == TimeSpan.Zero &&
            without.MessageStatus == EventMessageAvailability.NotRequested,
            "Structured metadata is kept in UTC without attempting message formatting by default");

        int calls = 0;
        var available = WindowsEventRecordProjection.Project(input, () => { calls++; return true; });
        var unavailable = WindowsEventRecordProjection.Project(input, () => { calls++; return false; });
        check(calls == 2 && available.Fields == expected && unavailable.Fields == expected &&
            available.MessageStatus == EventMessageAvailability.Available &&
            unavailable.MessageStatus == EventMessageAvailability.Unavailable,
            "An explicit optional format probe runs once and never returns formatted text");

        const string privateDetail = "synthetic formatter detail that must not be emitted";
        var denied = WindowsEventRecordProjection.Project(input, () => throw new UnauthorizedAccessException(privateDetail));
        var broken = WindowsEventRecordProjection.Project(input, () => throw new IOException(privateDetail));
        var badFormat = WindowsEventRecordProjection.Project(input, () => throw new FormatException(privateDetail));
        var unsupported = WindowsEventRecordProjection.Project(input, () => throw new NotSupportedException(privateDetail));
        check(denied.Fields == expected && broken.Fields == expected && badFormat.Fields == expected &&
            unsupported.Fields == expected && denied.MessageStatus == EventMessageAvailability.AccessDenied &&
            broken.MessageStatus == EventMessageAvailability.Failed &&
            badFormat.MessageStatus == EventMessageAvailability.Failed &&
            unsupported.MessageStatus == EventMessageAvailability.Unavailable &&
            !System.Text.Json.JsonSerializer.Serialize(new[] { denied, broken, badFormat, unsupported })
                .Contains(privateDetail, StringComparison.Ordinal),
            "Optional message failures retain exact structured fields without disclosing error details");

        bool called = false;
        check(Reject(() => WindowsEventRecordProjection.Project(input with { RecordId = 0 },
                () => { called = true; return true; })) && !called &&
            Reject(() => WindowsEventRecordProjection.Project(input with { EventId = 65536 })) &&
            Reject(() => WindowsEventRecordProjection.Project(input with { Created = default })),
            "Invalid metadata is rejected before optional rendering");
        try
        {
            WindowsEventRecordProjection.Project(input, () => throw new OperationCanceledException());
            check(false, "Cancellation must propagate");
        }
        catch (OperationCanceledException)
        {
            check(true, "Cancellation is not reclassified as a message format failure");
        }
    }

    private static bool Reject(Action operation)
    {
        try { operation(); }
        catch (ArgumentException) { return true; }
        return false;
    }
}
