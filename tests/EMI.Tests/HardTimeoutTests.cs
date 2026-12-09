using System.Diagnostics;
using EMI.Application;

internal static class HardTimeoutTests
{
    public static void Run(Action<bool, string> check)
    {
        var completed = HardTimeout.Run(_ => 41 + 1, TimeSpan.FromSeconds(5), CancellationToken.None);
        check(completed.Outcome == HardTimeoutOutcome.Completed && completed.Value == 42,
            "A fast call completes with its value");

        var faulted = HardTimeout.Run<int>(_ => throw new InvalidOperationException("synthetic-secret"),
            TimeSpan.FromSeconds(5), CancellationToken.None);
        check(faulted.Outcome == HardTimeoutOutcome.Faulted && faulted.Value == 0,
            "A throwing call reports a fault without returning its value");

        var workCancelled = HardTimeout.Run<int>(
            _ => throw new OperationCanceledException(new CancellationToken(canceled: true)),
            TimeSpan.FromSeconds(5), CancellationToken.None);
        check(workCancelled.Outcome == HardTimeoutOutcome.WorkCancelled,
            "Cancellation raised by the work stays distinct from a caller cancellation");

        using var caller = new CancellationTokenSource();
        caller.Cancel();
        bool started = false;
        var cancelled = HardTimeout.Run(_ =>
        {
            started = true;
            return 1;
        }, TimeSpan.FromSeconds(5), caller.Token);
        check(cancelled.Outcome == HardTimeoutOutcome.Cancelled && !started,
            "A pre-cancelled caller does not start the work");

        using var release = new ManualResetEventSlim(false);
        var stopwatch = Stopwatch.StartNew();
        var timedOut = HardTimeout.Run(_ =>
        {
            release.Wait(TimeSpan.FromSeconds(20));
            return 7;
        }, TimeSpan.FromMilliseconds(200), CancellationToken.None);
        stopwatch.Stop();
        try
        {
            check(timedOut.Outcome == HardTimeoutOutcome.TimedOut && timedOut.Value == 0 &&
                  stopwatch.Elapsed < TimeSpan.FromSeconds(5),
                "Blocking work is abandoned at the deadline without blocking the caller");
        }
        finally
        {
            release.Set();
            Thread.Sleep(50);
        }

        using var raceRelease = new ManualResetEventSlim(false);
        using var duringCall = new CancellationTokenSource();
        try
        {
            var waiter = Task.Run(() => HardTimeout.Run(_ =>
            {
                raceRelease.Wait(TimeSpan.FromSeconds(10));
                return 5;
            }, TimeSpan.FromSeconds(10), duringCall.Token));
            Thread.Sleep(150);
            duringCall.Cancel();
            raceRelease.Set();
            var result = waiter.GetAwaiter().GetResult();
            check(result.Outcome == HardTimeoutOutcome.Cancelled && result.Value == 0,
                "A caller cancellation during the call wins over the completed work");
        }
        finally
        {
            raceRelease.Set();
            Thread.Sleep(50);
        }

        CheckRejected(() => HardTimeout.Run(_ => 1, TimeSpan.Zero, CancellationToken.None),
            check, "a zero deadline");
        CheckRejected(() => HardTimeout.Run(_ => 1, TimeSpan.FromSeconds(-1), CancellationToken.None),
            check, "a negative deadline");
        CheckRejected(() => HardTimeout.Run(_ => 1, HardTimeout.MaxTimeout.Add(TimeSpan.FromSeconds(1)),
            CancellationToken.None), check, "a deadline above the maximum");
        CheckRejected(() => HardTimeout.Run<int>(null!, TimeSpan.FromSeconds(1), CancellationToken.None),
            check, "null work");
        check(HardTimeout.Run(_ => 1, HardTimeout.MaxTimeout, CancellationToken.None).Outcome ==
              HardTimeoutOutcome.Completed,
            "The maximum deadline is accepted");
    }

    private static void CheckRejected(Action action, Action<bool, string> check, string input)
    {
        try
        {
            action();
        }
        catch (Exception error) when (error is ArgumentException)
        {
            check(true, $"Hard timeout rejects {input}");
            return;
        }

        check(false, $"Hard timeout rejects {input}");
    }
}
