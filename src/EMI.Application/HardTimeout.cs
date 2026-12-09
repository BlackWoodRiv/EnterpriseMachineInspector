namespace EMI.Application;

/// <summary>Outcome of one isolated synchronous call.</summary>
public enum HardTimeoutOutcome
{
    /// <summary>The work returned a value before the deadline.</summary>
    Completed,

    /// <summary>The deadline expired. The caller continued and the work was abandoned.</summary>
    TimedOut,

    /// <summary>The work threw an exception. The exception text is not returned.</summary>
    Faulted,

    /// <summary>The caller cancelled before or during the call.</summary>
    Cancelled,

    /// <summary>The work observed its own cancellation without a caller cancellation.</summary>
    WorkCancelled
}

/// <summary>Result of the isolated call. <paramref name="Value"/> is set only for <see cref="HardTimeoutOutcome.Completed"/>.</summary>
public sealed record HardTimeoutResult<T>(HardTimeoutOutcome Outcome, T? Value);

/// <summary>
/// Runs one synchronous operation on a dedicated background thread with a hard deadline. This is
/// for native calls that can block without honoring cancellation, for example a stopped service
/// control manager or a hung remote handle. The caller is never blocked past the deadline, because
/// the harness does not wait for abandoned work.
/// </summary>
public static class HardTimeout
{
    /// <summary>Upper bound that keeps one stuck call from consuming a whole scan budget.</summary>
    public static TimeSpan MaxTimeout { get; } = TimeSpan.FromMinutes(10);

    /// <summary>
    /// Executes <paramref name="work"/> on an isolated thread and returns when it finishes, fails,
    /// is cancelled, or the deadline expires. On timeout the harness signals the linked token and
    /// returns at once; a native call that ignores the token keeps its thread until it returns on
    /// its own, so callers must keep hard timeouts short and sequential.
    /// </summary>
    /// <param name="work">Synchronous operation. It receives a token linked to <paramref name="cancellationToken"/>.</param>
    /// <param name="timeout">Positive deadline, at most <see cref="MaxTimeout"/>.</param>
    /// <param name="cancellationToken">Caller cancellation. It wins over a pending result.</param>
    /// <exception cref="ArgumentNullException"><paramref name="work"/> is null.</exception>
    /// <exception cref="ArgumentOutOfRangeException">The deadline is zero, negative or above <see cref="MaxTimeout"/>.</exception>
    public static HardTimeoutResult<T> Run<T>(
        Func<CancellationToken, T> work, TimeSpan timeout, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(work);
        if (timeout <= TimeSpan.Zero || timeout > MaxTimeout)
            throw new ArgumentOutOfRangeException(nameof(timeout));
        if (cancellationToken.IsCancellationRequested)
            return new(HardTimeoutOutcome.Cancelled, default);

        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var task = Task.Factory.StartNew(
            () => work(linked.Token), linked.Token, TaskCreationOptions.LongRunning, TaskScheduler.Default);

        bool finished;
        try
        {
            finished = task.Wait(timeout);
        }
        catch (AggregateException)
        {
            finished = true;
        }

        if (!finished)
        {
            // Signal cooperative work, then return without waiting for it.
            linked.Cancel();
            return new(HardTimeoutOutcome.TimedOut, default);
        }

        if (cancellationToken.IsCancellationRequested)
            return new(HardTimeoutOutcome.Cancelled, default);
        if (task.IsCompletedSuccessfully)
            return new(HardTimeoutOutcome.Completed, task.Result);
        if (task.Exception is { } aggregate)
        {
            bool workCancelled = aggregate.Flatten().InnerExceptions
                .All(exception => exception is OperationCanceledException);
            return new(workCancelled ? HardTimeoutOutcome.WorkCancelled : HardTimeoutOutcome.Faulted, default);
        }

        return new(HardTimeoutOutcome.Faulted, default);
    }
}
