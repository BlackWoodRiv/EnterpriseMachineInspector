using EMI.Application.Analysis;

internal static class EventRetentionWindowTests
{
    internal static void Run(Action<bool, string> check)
    {
        var start = new DateTimeOffset(2026, 12, 9, 8, 0, 0, TimeSpan.Zero);
        var end = start.AddHours(1);
        CheckQueryFilter(check, start, end);
        CheckRecordProjection(check, start);
        CheckBoundedRead(check, start, end);
        CheckEventTrends(check, start, end);
        var requested = new EventUtcInterval(start, end);
        CheckReportCoverage(check, requested);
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

    private static void CheckReportCoverage(Action<bool, string> check, EventUtcInterval requested)
    {
        const string scope = "fixture-event-scope";
        var empty = EventRetentionWindow.FromBoundedRead(scope, requested,
            new(WindowsEventReadOutcome.SourceExhausted, []));
        check(empty.Actual == requested && empty.QueryState == EventWindowQueryState.Complete &&
            empty.RetentionBoundary == EventRetentionBoundary.Unknown && empty.EarliestRetainedUtc is null,
            "An exhausted empty query records execution but does not establish retention or retained event coverage");
        var capped = EventRetentionWindow.FromBoundedRead(scope, requested,
            new(WindowsEventReadOutcome.RecordLimitReached, []), requested.StartUtc.AddTicks(1));
        check(capped is { QueryState: EventWindowQueryState.Partial, Actual: null, RetentionBoundary: EventRetentionBoundary.TruncatedStart } &&
            capped.EarliestRetainedUtc == requested.StartUtc.AddTicks(1),
            "An independent retained lower bound does not establish the executed time span of capped evidence");
        var invalid = EventRetentionWindow.FromBoundedRead(scope, requested,
            new(WindowsEventReadOutcome.InvalidRecord, []), requested.StartUtc);
        check(invalid is { QueryState: EventWindowQueryState.Partial, Actual: null, EarliestRetainedUtc: null },
            "Invalid evidence preserves partial coverage but cannot corroborate independently claimed retention");
        var denied = EventRetentionWindow.FromBoundedRead(scope, requested,
            new(WindowsEventReadOutcome.AccessDenied, []), requested.StartUtc);
        var unavailable = EventRetentionWindow.FromBoundedRead(scope, requested,
            new(WindowsEventReadOutcome.SourceUnavailable, []), requested.StartUtc);
        check(denied is { QueryState: EventWindowQueryState.AccessDenied, Actual: null, EarliestRetainedUtc: null } &&
            unavailable is { QueryState: EventWindowQueryState.Unavailable, Actual: null, EarliestRetainedUtc: null },
            "Denied and unavailable evidence are distinct and never release retained range information");
        var exactEnd = EventRetentionWindow.FromBoundedRead(scope, requested,
            new(WindowsEventReadOutcome.SourceExhausted, []), requested.EndUtc);
        var beforeEnd = EventRetentionWindow.FromBoundedRead(scope, requested,
            new(WindowsEventReadOutcome.SourceExhausted, []), requested.EndUtc.AddTicks(-1));
        check(exactEnd.RetentionBoundary == EventRetentionBoundary.BeginsAfterRequest &&
            beforeEnd.RetentionBoundary == EventRetentionBoundary.TruncatedStart,
            "The exact exclusive end is outside the requested retention window");
        check(Reject(() => EventRetentionWindow.FromBoundedRead(scope, requested, new((WindowsEventReadOutcome)99, []))),
            "Undefined provider outcomes are not reclassified as successful execution");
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

    private static void CheckBoundedRead(Action<bool, string> check, DateTimeOffset start, DateTimeOffset end)
    {
        const WindowsEventLevels selected = WindowsEventLevels.Warning;
        var interval = new EventUtcInterval(start, end);
        var row = new WindowsEventRecordFields(10, 301, 3, start);
        var source = new TestCursor(_ => row);
        int formatAttempts = 0;
        var limited = BoundedWindowsEventRead.Read(interval, selected, 1, (predicate, _) =>
        {
            check(predicate == WindowsEventQueryFilter.Build(interval, selected), "Only the bounded typed predicate enters the cursor");
            return source;
        }, _ => { formatAttempts++; throw new IOException("Synthetic failure"); });
        check(source.ReadCalls == 1 && source.Disposed && formatAttempts == 1 &&
            limited.Outcome == WindowsEventReadOutcome.RecordLimitReached && limited.Records.Count == 1 &&
            limited.Records[0].Fields == row && limited.Records[0].MessageStatus == EventMessageAvailability.Failed,
            "The exact budget never reads ahead and a message failure does not erase the accepted record");

        var empty = new TestCursor(_ => null);
        var exhausted = BoundedWindowsEventRead.Read(interval, selected, 2, (_, _) => empty);
        check(exhausted.Outcome == WindowsEventReadOutcome.SourceExhausted && exhausted.Records.Count == 0 &&
            empty.ReadCalls == 1 && empty.Disposed, "Explicit exhaustion differs from a budget, denial or unavailable provider");

        foreach (var outside in new[] { row with { Created = end }, row with { Created = start.AddTicks(-1) },
            row with { Level = 4 }, row with { Level = 255 }, row with { EventId = -1 }, row with { RecordId = 0 } })
        {
            var mismatch = new TestCursor(_ => outside);
            bool formatted = false;
            var failure = BoundedWindowsEventRead.Read(interval, selected, 2, (_, _) => mismatch,
                _ => { formatted = true; return true; });
            check(failure.Outcome == WindowsEventReadOutcome.InvalidRecord && failure.Records.Count == 0 &&
                mismatch.ReadCalls == 1 && mismatch.Disposed && !formatted,
                "Nonconforming records stop the read, do not reach formatting, and are not exposed");
        }

        int read = 0;
        var interrupted = new TestCursor(_ => read++ == 0 ? row : throw new UnauthorizedAccessException("Synthetic"));
        var denied = BoundedWindowsEventRead.Read(interval, selected, 3, (_, _) => interrupted);
        var unavailable = BoundedWindowsEventRead.Read(interval, selected, 3, (_, _) => throw new IOException("Synthetic"));
        check(denied.Outcome == WindowsEventReadOutcome.AccessDenied && denied.Records.Count == 1 && interrupted.Disposed &&
            unavailable.Outcome == WindowsEventReadOutcome.SourceUnavailable && unavailable.Records.Count == 0,
            "A denied cursor preserves validated independent rows and is distinct from unavailability");

        bool opened = false;
        check(Reject(() => BoundedWindowsEventRead.Read(interval, selected, 0,
                (_, _) => { opened = true; return empty; })) &&
            Reject(() => BoundedWindowsEventRead.Read(interval, selected, BoundedWindowsEventRead.MaxRecords + 1,
                (_, _) => { opened = true; return empty; })) && !opened,
            "Invalid record budgets cannot open the source");

        using var cancellation = new CancellationTokenSource();
        var cancelled = new TestCursor(token =>
        {
            check(token == cancellation.Token, "The cursor receives the caller cancellation token");
            cancellation.Cancel();
            return row;
        });
        try
        {
            BoundedWindowsEventRead.Read(interval, selected, 3, (_, _) => cancelled,
                _ => { formatAttempts++; return true; }, cancellation.Token);
            check(false, "Cancellation must propagate");
        }
        catch (OperationCanceledException)
        {
            check(cancelled.Disposed && cancelled.ReadCalls == 1 && formatAttempts == 1,
                "Mid-read cancellation disposes the cursor and does not format the just-returned record");
        }
        try
        {
            BoundedWindowsEventRead.Read(interval, selected, 3,
                (_, _) => { opened = true; return empty; }, cancellationToken: cancellation.Token);
            check(false, "Pre-cancelled read must not open a cursor");
        }
        catch (OperationCanceledException)
        {
            check(!opened, "Pre-cancelled read never opens a cursor");
        }
    }

    private sealed class TestCursor(Func<CancellationToken, WindowsEventRecordFields?> next) : IWindowsEventRecordCursor
    {
        internal int ReadCalls { get; private set; }
        internal bool Disposed { get; private set; }

        public WindowsEventRecordFields? ReadNext(CancellationToken cancellationToken)
        {
            ReadCalls++;
            return next(cancellationToken);
        }

        public void Dispose() => Disposed = true;
    }

    private static void CheckEventTrends(Action<bool, string> check, DateTimeOffset start, DateTimeOffset end)
    {
        Guid Key(int n) => new(n, 0, 0, new byte[8]);
        var (left, right, missing, denied) = (Key(1), Key(2), Key(3), Key(4));
        var range = new EventUtcInterval(start, end);
        var half = TimeSpan.FromMinutes(30);
        EventTrendSource[] sources = [new(missing, EventTrendCoverage.Unobserved),
            new(right, EventTrendCoverage.Complete, range), new(left, EventTrendCoverage.Complete, range),
            new(denied, EventTrendCoverage.AccessDenied)];
        EventTrendObservation row(Guid source, long record, DateTimeOffset time, byte level) =>
            new(source, new(record, 301, level, time));
        var startEvent = row(left, 1, start, 3);
        EventTrendObservation[] input = [row(right, 3, start.AddMinutes(29), 2), startEvent,
            row(left, 2, start.Add(half).ToOffset(TimeSpan.FromHours(-5)), 4), startEvent];

        var complete = BoundedEventTrend.Summarize(range, half, sources, input);
        var a = complete.Sources[0].Buckets;
        var b = complete.Sources[1].Buckets;
        check(complete.Outcome == EventTrendOutcome.Summarized && a[0].CompleteCount == 1 &&
            a[0].ObservedByLevel[3] == 1 && a[1].ObservedByLevel[4] == 1 && a[1].ChangeFromPrevious == 0 &&
            a[1].StartUtc == start.Add(half) && a[1].StartUtc.Offset == TimeSpan.Zero,
            "Half-open UTC membership, scoped deduplication, and level counts stay deterministic");
        check(b[1].CompleteCount == 0 && b[1].ChangeFromPrevious == -1 &&
            complete.Sources[2].Buckets.All(bucket => bucket.CompleteCount is null && bucket.Coverage == EventTrendCoverage.Unobserved) &&
            complete.Sources[3].Buckets.All(bucket => bucket.CompleteCount is null && bucket.Coverage == EventTrendCoverage.AccessDenied),
            "Observed zero is distinct from unobserved or denied coverage");
        check(complete.CoObservation.First() == new EventTrendOverlap(left, right, 2, 1) &&
            complete.CoObservation.Count == 6 &&
            complete.CoObservation.Where(edge => edge.First == missing || edge.Second == missing).All(edge => edge.JointlyObservedBuckets == 0),
            "Co-observation counts only jointly complete windows without suggesting causality");

        var clipped = BoundedEventTrend.Summarize(range, half,
            [new(left, EventTrendCoverage.Complete, new(start, start.AddMinutes(40))),
             new(right, EventTrendCoverage.Partial, range)], [startEvent]);
        check(clipped.Sources[0].Buckets[0].CompleteCount == 1 &&
            clipped.Sources[0].Buckets[1] is { Coverage: EventTrendCoverage.Partial, CompleteCount: null, ChangeFromPrevious: null } &&
            clipped.CoObservation.Single().JointlyObservedBuckets == 0,
            "Coverage clipped mid-bucket does not produce a zero or a trend delta");
        var bad = BoundedEventTrend.Summarize(range, half, sources,
            [startEvent, startEvent with { Fields = startEvent.Fields with { Level = 2 } },
             row(left, 2, end, 3), row(Key(9), 2, start, 3), row(right, 4, start, 2)]);
        check(bad.ConflictingIdentities == 1 && bad.InvalidObservations == 2 &&
            bad.Sources[0].Buckets.All(bucket => bucket.CompleteCount is null && bucket.ObservedCount == 0) &&
            bad.Sources[1].Buckets[0].CompleteCount == 1,
            "Conflicting or out-of-scope records do not become evidence and degrade only the affected scope");
        check(BoundedEventTrend.Summarize(range, half, [sources[0], sources[0]], []).Outcome == EventTrendOutcome.InvalidSource &&
            BoundedEventTrend.Summarize(range, half, [new(left, EventTrendCoverage.AccessDenied, range)], []).Outcome == EventTrendOutcome.InvalidSource,
            "Duplicate source declarations and inconsistent coverage are rejected");
        check(BoundedEventTrend.Summarize(range, TimeSpan.FromMinutes(1), sources, []).Outcome == EventTrendOutcome.LimitExceeded &&
            BoundedEventTrend.Summarize(range, half, sources, Enumerable.Repeat(startEvent, BoundedEventTrend.MaxObservations + 1).ToArray()) is
                { Outcome: EventTrendOutcome.LimitExceeded, Sources.Count: 0 },
            "Oversize buckets or input do not emit partial results");
        var differentFilters = BoundedEventTrend.Summarize(range, half,
            [new(left, EventTrendCoverage.Complete, range, WindowsEventLevels.Warning),
             new(right, EventTrendCoverage.Complete, range, WindowsEventLevels.Error)], [startEvent]);
        check(differentFilters.Sources[0].Buckets[0].ObservedByLevel[2] is null &&
            differentFilters.Sources[0].Buckets[0].ObservedByLevel[3] == 1 &&
            differentFilters.CoObservation.Single() is { ComparableLevels: false, JointlyObservedBuckets: 0 },
            "Unselected levels are not observed zero and unmatched filters are not compared");
        var lastBucket = BoundedEventTrend.Summarize(range, TimeSpan.FromMinutes(40), sources.Reverse().ToArray(), input.Reverse().ToArray());
        check(lastBucket.Sources[0].Buckets[1].EndUtc == end &&
            lastBucket.Sources[0].Buckets[1].EndUtc - lastBucket.Sources[0].Buckets[1].StartUtc == TimeSpan.FromMinutes(20),
            "Final partial-length bucket remains bounded by the requested UTC window");
    }

    private static bool Reject(Action operation)
    {
        try { operation(); }
        catch (ArgumentException) { return true; }
        return false;
    }
}
