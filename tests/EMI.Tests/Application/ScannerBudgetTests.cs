using EMI.Abstractions;
using EMI.Application;
using EMI.Domain;

internal static class ScannerBudgetTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        var plan = Catalog.ForProfile("quick").Take(2).ToArray();
        var finished = false;
        var slow = new TestCollector(plan[0], async token =>
        {
            try
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, token);
                return new Collection(RunStatus.Success, "unexpected", []);
            }
            finally
            {
                finished = true;
            }
        });
        var next = new TestCollector(plan[1], _ => Task.FromResult(new Collection(
            finished ? RunStatus.Success : RunStatus.Failed, "Independent collector", [])));
        var scanner = new Scanner(new CollectorRegistry([slow, next]), TimeProvider.System,
            TimeSpan.FromMilliseconds(50));
        var timeout = await scanner.ScanAsync("fixture", "quick", plan, default).WaitAsync(TimeSpan.FromSeconds(5));
        check(timeout.Status == RunStatus.Partial &&
            timeout.Runs[0].Result is { Status: RunStatus.Partial, ErrorCode: "CollectorTimeout" } &&
            timeout.Runs[1].Result.Status == RunStatus.Success,
            "Cooperative timeout remains partial, and cleanup finishes before the next collector");

        using var cancellation = new CancellationTokenSource();
        var userCancelled = new TestCollector(plan[0], token =>
        {
            cancellation.Cancel();
            token.ThrowIfCancellationRequested();
            return Task.FromResult(new Collection(RunStatus.Success, "unexpected", []));
        });
        scanner = new Scanner(new CollectorRegistry([userCancelled, next]), TimeProvider.System);
        var cancelled = await scanner.ScanAsync("fixture", "quick", plan, cancellation.Token);
        check(cancelled.Status == RunStatus.Cancelled &&
            cancelled.Runs.All(run => run.Result is { Status: RunStatus.Cancelled, ErrorCode: null }),
            "Caller cancellation takes precedence and prevents subsequent collection");

        var clock = new ManualClock();
        var late = new TestCollector(plan[0], _ =>
        {
            clock.Advance(TimeSpan.FromSeconds(2));
            return Task.FromResult(new Collection(RunStatus.Success, "Late native result",
                [new Observation("fixture", "field", 1, "fixture", clock.GetUtcNow())]));
        });
        scanner = new Scanner(new CollectorRegistry([late]), clock, TimeSpan.FromSeconds(1));
        var overrun = await scanner.ScanAsync("fixture", "custom", [plan[0]], default);
        check(overrun.Runs[0].Result is { ErrorCode: "CollectorTimeout", Observations.Count: 1 },
            "Late completion is classified using monotonic time and retains available observations");
    }

    private sealed class TestCollector(
        CollectorDescriptor descriptor, Func<CancellationToken, Task<Collection>> collect) : ICollector
    {
        public CollectorDescriptor Descriptor => descriptor;

        public Task<Collection> CollectAsync(CancellationToken cancellationToken) => collect(cancellationToken);
    }

    private sealed class ManualClock : TimeProvider
    {
        private long ticks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp() => ticks;

        public void Advance(TimeSpan duration) => ticks += duration.Ticks;
    }
}
