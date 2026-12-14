using EMI.Application.Analysis;

internal static class ProcessSamplingWindowTests
{
    internal static void Run(Action<bool, string> check)
    {
        Guid a = new(101, 0, 0, new byte[8]), b = new(102, 0, 0, new byte[8]);
        var before = new MonotonicProcessSnapshot(1, true,
            [new(1, a, 0), new(2, a, 5), new(3, null, 0), new(4, a, 2), new(5, a, 8), new(6, a, null)]);
        var after = new MonotonicProcessSnapshot(TimeSpan.TicksPerSecond, true,
            [new(1, a, 0), new(2, b, 40), new(3, a, 1), new(5, a, 7), new(6, a, 10), new(7, b, 0)]);
        check(ProcessSamplingWindow.Compare(before, after) == new ProcessSamplingWindowCounts(1, 2, 1, 1, 1, 1, 0),
            "Reuse, unknown identity, equal valid counters, regressions and one-sided observations are kept separate");
        var partial = ProcessSamplingWindow.Compare(before with { CoverageComplete = false },
            after with { CoverageComplete = false });
        check(partial is { ObservedOnlyAtStart: 0, ObservedOnlyAtEnd: 0, OtherSampleIncomplete: 2 },
            "An incomplete opposite snapshot cannot establish a definite one-sided observation");
        check(ProcessSamplingWindow.Compare(before, after with { SampleTicks = before.SampleTicks }) is
            { InvalidEvidence: true, ComparableCounters: 0 } &&
            ProcessSamplingWindow.Compare(before, after with { SampleTicks = ProcessSamplingWindow.MaximumWindowTicks + 2 }) is
                { LimitExceeded: true, ComparableCounters: 0 },
            "Monotonic order and bounded windows are required");
        check(ProcessSamplingWindow.Compare(before, after with { Observations = [new(1, a, -1)] }) is
            { InvalidEvidence: true } &&
            ProcessSamplingWindow.Compare(before, after with { Observations = [new(1, a, 1), new(1, b, 2)] }) is
                { InvalidEvidence: true }, "Negative counters and ambiguous duplicate IDs fail closed");
        check(ProcessSamplingWindow.Compare(before, after with { Observations = Enumerable.Repeat(
                new TimedProcessObservation(1, a, 1), ProcessSamplingWindow.MaximumObservationsPerSnapshot + 1).ToArray() })
            is { LimitExceeded: true }, "Observation budget is checked before joining");

        CheckSamplerAsync(before, after, check).GetAwaiter().GetResult();
        CheckProcessCounterDeltas(a, b, check);
        CheckTrafficProjection(a, b, check);
        CheckScopedTrafficAsync(a, b, check).GetAwaiter().GetResult();
    }

    private static void CheckTrafficProjection(Guid a, Guid foreign, Action<bool, string> check)
    {
        check(ProcessTrafficWindow.Project(10, 20, [a], [], true, 0) is
            { Coverage: ProcessTrafficCoverage.Complete, ObservedSentBytes: 0, ObservedReceivedBytes: 0, ObservedUnattributedBytes: 0 } &&
            ProcessTrafficWindow.Project(10, 20, [a], [], true, null) is
            { Coverage: ProcessTrafficCoverage.Unknown, ObservedSentBytes: null, ObservedReceivedBytes: null } &&
            ProcessTrafficWindow.Project(10, 20, [a], [], false, 0) is
            { Coverage: ProcessTrafficCoverage.Partial, ObservedSentBytes: null, ObservedReceivedBytes: null, ObservedUnattributedBytes: null },
            "Zero traffic requires a complete window and a known zero dropped-event count.");
        var sample = ProcessTrafficWindow.Project(10, 20, [a],
            [new(a, 10, ProcessTrafficDirection.Send, 20),
             new(a, 19, ProcessTrafficDirection.Send, 30),
             new(a, 20, ProcessTrafficDirection.Receive, 100),
             new(foreign, 15, ProcessTrafficDirection.Receive, 300),
             new(null, 15, ProcessTrafficDirection.Receive, 900)], true, 1);
        check(sample is { Coverage: ProcessTrafficCoverage.Partial, MatchedEvents: 2, MatchedInstances: 1,
            DroppedEvents: 1, UnattributedEvents: 1, RejectedEvents: 2,
            ObservedSentBytes: 50, ObservedReceivedBytes: null, ObservedUnattributedBytes: 900 },
            "Only authorized instance evidence inside the half-open window contributes traffic totals.");
        check(ProcessTrafficWindow.Project(10, 20, [a], [new(a, 11, ProcessTrafficDirection.Receive, 5)], true, 0)
            is { Coverage: ProcessTrafficCoverage.Complete, ObservedSentBytes: 0, ObservedReceivedBytes: 5 },
            "Known receive evidence stays distinct from a verified zero send total.");
        var protocolSample = new NormalizedProcessTraffic[]
        {
            new(a, 10, ProcessTrafficDirection.Send, 12, ProcessTrafficProtocol.Tcp),
            new(a, 11, ProcessTrafficDirection.Receive, 15, ProcessTrafficProtocol.Udp)
        };
        check(ProcessTrafficWindow.Project(10, 20, [a], protocolSample, true, 0) is
            { ProtocolCoverageComplete: true, TcpSentBytes: 12, TcpReceivedBytes: 0, UdpSentBytes: 0, UdpReceivedBytes: 15 },
            "A complete classified sample permits a zero for an unobserved protocol/direction.");
        check(ProcessTrafficWindow.Project(10, 20, [a],
            [..protocolSample, new(a, 12, ProcessTrafficDirection.Receive, 4)], true, 0) is
            { Coverage: ProcessTrafficCoverage.Complete, ProtocolCoverageComplete: false, MatchedEventsWithoutProtocol: 1,
                TcpSentBytes: 12, TcpReceivedBytes: null, UdpSentBytes: null, UdpReceivedBytes: 15, ObservedReceivedBytes: 19 },
            "Unclassified traffic stays in the overall total but cannot make a missing protocol subtotal zero.");
        check(ProcessTrafficWindow.Project(10, 20, [a, a], [], true, 0) is
            { Coverage: ProcessTrafficCoverage.Invalid, MatchedEvents: null } &&
            ProcessTrafficWindow.Project(10, 20, [a], Enumerable.Repeat(
                new NormalizedProcessTraffic(a, 10, ProcessTrafficDirection.Send, 2),
                ProcessTrafficWindow.MaximumEvents + 1).ToArray(), true, 0) is
            { Coverage: ProcessTrafficCoverage.LimitExceeded, ObservedSentBytes: null },
            "Duplicate approvals and oversized inputs cannot create traffic claims.");
    }

    private static async Task CheckScopedTrafficAsync(Guid instance, Guid foreign, Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 13, 0, 0, 0, TimeSpan.Zero);
        var clock = new TrafficClock(now);
        var approval = new ApprovedProcessTrafficScope(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(),
            instance, now.AddMinutes(-1), now.AddMinutes(1));
        var sample = new SuppliedProcessTrafficWindow(approval.Scope, approval.Snapshot, approval.Timebase,
            now.AddSeconds(-2), now, 0, 2 * TimeSpan.TicksPerSecond, false, 1,
            [new(instance, 0, ProcessTrafficDirection.Send, 20),
             new(foreign, 1, ProcessTrafficDirection.Receive, 100),
             new(null, 2, ProcessTrafficDirection.Receive, 30)]);
        var rows = await Collect(sample);
        check(rows.Status == EMI.Domain.RunStatus.Partial &&
            rows.Observations.Any(o => o is { Field: "observedSentBytes", Value: 20L, ValueStatus: "Partial" }) &&
            rows.Observations.Any(o => o is { Field: "observedReceivedBytes", Value: null, ValueStatus: "Unresolved" }) &&
            rows.Observations.Any(o => o is { Field: "rejectedTrafficEventCount", Value: 1 }) &&
            rows.Observations.Any(o => o is { Field: "observedUnattributedBytes", Value: 30L, ValueStatus: "Partial" }),
            "The supplied collector marks observed subtotals partial and does not invent the opposite direction.");
        var emptyPartial = await Collect(sample with { Events = [] });
        check(emptyPartial.Observations.Any(o => o is
                { Field: "observedUnattributedBytes", Value: null, ValueStatus: "Unresolved" }),
            "An incomplete sample with no unattributed events must not invent a zero byte total.");
        var completeSample = await Collect(sample with { CaptureComplete = true, DroppedEvents = 0,
            Events = [new(instance, 0, ProcessTrafficDirection.Send, 31)] });
        check(completeSample.Status == EMI.Domain.RunStatus.Success &&
            completeSample.Observations.Any(o => o is { Field: "averageSentBytesPerSecond", Value: 15.5m,
                ValueStatus: "Present", Unit: "bytes/second" }) &&
            completeSample.Observations.Any(o => o is { Field: "averageReceivedBytesPerSecond", Value: 0m,
                ValueStatus: "Present" }) &&
            rows.Observations.Any(o => o is { Field: "averageSentBytesPerSecond", Value: null, ValueStatus: "Unresolved" }),
            "Only complete samples produce directional average rates, separate from partial byte subtotals.");
        string serialized = System.Text.Json.JsonSerializer.Serialize(rows);
        check(new[] { instance, foreign, approval.Scope, approval.Snapshot, approval.Timebase }.All(id =>
            !serialized.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase)),
            "No opaque keys or approval identifiers appear in the report.");
        check((await Collect(sample with { Timebase = foreign })).Observations is [{ Value: "ScopeMismatch" }] &&
            (await Collect(sample with { EndedAt = now.AddTicks(1) })).Observations is [{ Value: "OutsideCaptureWindow" }] &&
            (await Collect(sample with { EndTicks = 1 })).Observations is [{ Value: "CaptureTimeMismatch" }],
            "Foreign, future and mismatched clocks cannot produce traffic observations.");
        int calls = 0;
        var denied = await new ScopedProcessTrafficCollector(approval with { ExpiresAt = now }, (_, _) =>
        {
            calls++;
            return ValueTask.FromResult<SuppliedProcessTrafficWindow?>(sample);
        }, clock).CollectAsync(default);
        var late = await new ScopedProcessTrafficCollector(approval, (_, _) =>
        {
            calls++;
            clock.Utc = approval.ExpiresAt;
            return ValueTask.FromResult<SuppliedProcessTrafficWindow?>(sample);
        }, clock).CollectAsync(default);
        check(denied is { ErrorCode: "ProcessTrafficScopeNotApproved", Observations.Count: 0 } &&
            late is { ErrorCode: "ProcessTrafficWindowClosed", Observations.Count: 0 } && calls == 1,
            "An absent approval prevents provider invocation and late supplied evidence is not published.");

        Task<EMI.Domain.Collection> Collect(SuppliedProcessTrafficWindow item) =>
            new ScopedProcessTrafficCollector(approval, (_, _) =>
                ValueTask.FromResult<SuppliedProcessTrafficWindow?>(item), clock).CollectAsync(default);
    }

    private sealed class TrafficClock(DateTimeOffset utc) : TimeProvider
    {
        public DateTimeOffset Utc { get; set; } = utc;
        public override DateTimeOffset GetUtcNow() => Utc;
    }

    private static void CheckProcessCounterDeltas(Guid instance, Guid replacement, Action<bool, string> check)
    {
        var start = new ProcessCounterSample(TimeSpan.TicksPerSecond,
            new(7, instance, TimeSpan.TicksPerSecond), new(10, 4, 1, 200, 300, 50));
        var end = new ProcessCounterSample(3 * TimeSpan.TicksPerSecond,
            new(7, instance, 2 * TimeSpan.TicksPerSecond), new(11, 6, 1, 400, 600, 50));
        var result = ProcessCounterDelta.Calculate(start, end, 2);
        check(result == new ProcessCounterDelta(TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(1),
            25m, new(1, 2, 0, 200, 300, 0)),
            "CPU capacity percent uses logical processors and process I/O returns window deltas");

        var reset = end with { CumulativeIo = new(9, null, 2, 400, 299, 51),
            Process = end.Process with { CumulativeProcessorTicks = 1 } };
        check(ProcessCounterDelta.Calculate(start, reset, 2) is
            { ProcessorTimeDelta: null, MachineCpuPercent: null, IoDelta: { ReadOperations: null,
                WriteOperations: null, OtherOperations: 1, ReadBytes: 200, WrittenBytes: null, OtherBytes: 1 } },
            "Missing and reset counters leave their own delta unknown");
        check(ProcessCounterDelta.Calculate(start, end, null) is
            { MachineCpuPercent: null, ProcessorTimeDelta: not null, IoDelta.ReadBytes: 200 },
            "Unknown logical processor count affects only machine capacity percent");
        var overCapacity = end with { Process = end.Process with
            { CumulativeProcessorTicks = 4 * TimeSpan.TicksPerSecond } };
        check(ProcessCounterDelta.Calculate(start, overCapacity, 1) is
            { MachineCpuPercent: null, ProcessorTimeDelta: not null, IoDelta.ReadBytes: 200 },
            "An inconsistent machine capacity does not invalidate independent deltas");
        check(ProcessCounterDelta.Calculate(start, end with { Process = end.Process with { InstanceKey = replacement } }, 2)
            is null && ProcessCounterDelta.Calculate(start, end with
                { Process = end.Process with { InstanceKey = null } }, 2) is null,
            "Reused and unknown process instances have no comparable counters");
        check(ProcessCounterDelta.Calculate(start, end with { SampleTicks = start.SampleTicks }, 2) is null &&
            ProcessCounterDelta.Calculate(start, end with
                { SampleTicks = start.SampleTicks + ProcessSamplingWindow.MaximumWindowTicks + 1 }, 2) is null,
            "Missing elapsed time and oversized windows cannot produce metrics");
    }

    private static async Task CheckSamplerAsync(MonotonicProcessSnapshot before, MonotonicProcessSnapshot after,
        Action<bool, string> check)
    {
        var interval = TimeSpan.FromSeconds(2);
        var timeout = TimeSpan.FromSeconds(3);
        var clock = new SamplingClock();
        int reads = 0;
        var sampling = ProcessSamplingWindow.SampleAsync(
            _ => Task.FromResult(++reads == 1 ? before with { SampleTicks = long.MaxValue } : after with { SampleTicks = 0 }),
            interval, timeout, clock, default);
        clock.Advance(interval - TimeSpan.FromTicks(1));
        check(reads == 1 && !sampling.IsCompleted, "The second snapshot waits for the full monotonic interval");
        clock.Advance(TimeSpan.FromTicks(1));
        var counts = await sampling;
        check(reads == 2 && counts is { ReusedIdentifiers: 1, ObservedOnlyAtStart: 1, ObservedOnlyAtEnd: 1,
            ComparableCounters: 1, InvalidEvidence: false },
            "The sampler uses its own clock and preserves PID reuse and short-lived process evidence");

        using var caller = new CancellationTokenSource();
        clock = new SamplingClock();
        reads = 0;
        sampling = ProcessSamplingWindow.SampleAsync(_ =>
        {
            reads++;
            return Task.FromResult(before);
        }, interval, timeout, clock, caller.Token);
        caller.Cancel();
        try
        {
            await sampling;
            check(false, "Cancelled sampling must not return counts");
        }
        catch (OperationCanceledException)
        {
            check(reads == 1, "Cancellation during the interval prevents the second snapshot");
        }

        clock = new SamplingClock();
        var stalled = new TaskCompletionSource<MonotonicProcessSnapshot>();
        CancellationToken readToken = default;
        sampling = ProcessSamplingWindow.SampleAsync(token =>
        {
            readToken = token;
            return stalled.Task;
        }, interval, timeout, clock, default);
        clock.Advance(timeout);
        try
        {
            await sampling;
            check(false, "Timed-out sampling must not return counts");
        }
        catch (TimeoutException)
        {
            check(readToken.IsCancellationRequested, "The overall deadline cancels a pending snapshot and reports timeout");
        }
    }

    private sealed class SamplingClock : TimeProvider
    {
        private readonly List<OneShotTimer> timers = [];
        private long ticks;

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => ticks;

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            if (period != Timeout.InfiniteTimeSpan)
                throw new ArgumentOutOfRangeException(nameof(period));
            var timer = new OneShotTimer(ticks + dueTime.Ticks, callback, state);
            timers.Add(timer);
            return timer;
        }

        internal void Advance(TimeSpan duration)
        {
            ticks += duration.Ticks;
            foreach (var timer in timers.ToArray())
                timer.FireIfDue(ticks);
        }

        private sealed class OneShotTimer(long dueAt, TimerCallback callback, object? state) : ITimer
        {
            private int disposed;

            public bool Change(TimeSpan dueTime, TimeSpan period) => throw new NotSupportedException();
            public void Dispose() => Interlocked.Exchange(ref disposed, 1);
            public ValueTask DisposeAsync()
            {
                Dispose();
                return ValueTask.CompletedTask;
            }

            internal void FireIfDue(long now)
            {
                if (now >= dueAt && Interlocked.Exchange(ref disposed, 1) == 0)
                    callback(state);
            }
        }
    }
}
