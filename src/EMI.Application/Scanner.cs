using System.Diagnostics;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application;

/// <summary>Processed includes completed, failed, unsupported, or cancelled module results.</summary>
public readonly record struct ScanProgress(int Processed, int Total, string? ActiveModule);

public sealed class Scanner
{
    private readonly CollectorRegistry registry;
    private readonly TimeProvider clock;
    private readonly TimeSpan collectorBudget;

    public Scanner(CollectorRegistry registry, TimeProvider clock, TimeSpan? collectorBudget = null)
    {
        this.registry = registry;
        this.clock = clock;
        this.collectorBudget = collectorBudget ?? TimeSpan.FromSeconds(30);
        if (this.collectorBudget <= TimeSpan.Zero || this.collectorBudget > TimeSpan.FromMilliseconds(uint.MaxValue - 1))
            throw new ArgumentOutOfRangeException(nameof(collectorBudget));
    }

    public async Task<ScanReport> ScanAsync(
        string machineId, string profile, IReadOnlyList<CollectorDescriptor> plan,
        CancellationToken cancellationToken, Action<ScanProgress>? progress = null)
    {
        var started = clock.GetUtcNow();
        var runs = new List<CollectorRun>();
        foreach (var descriptor in plan)
        {
            progress?.Invoke(new(runs.Count, plan.Count, descriptor.Name));
            var runStarted = clock.GetUtcNow();
            var timer = Stopwatch.StartNew();
            var collector = registry.Find(descriptor.Id);
            var result = await RunAsync(collector, cancellationToken);
            runs.Add(new CollectorRun(Guid.NewGuid(), collector?.Descriptor ?? descriptor, runStarted, clock.GetUtcNow(),
                timer.Elapsed.TotalMilliseconds, result));
        }

        progress?.Invoke(new(runs.Count, plan.Count, null));
        var status = cancellationToken.IsCancellationRequested || runs.Any(run => run.Result.Status == RunStatus.Cancelled)
            ? RunStatus.Cancelled
            : runs.All(run => run.Result.Status == RunStatus.Success) ? RunStatus.Success : RunStatus.Partial;
        return new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), machineId, profile,
            started, clock.GetUtcNow(), status, runs);
    }

    private async Task<Collection> RunAsync(ICollector? collector, CancellationToken token)
    {
        if (token.IsCancellationRequested)
            return new Collection(RunStatus.Cancelled, "Cancelled before collection.", []);
        if (collector is null)
            return new Collection(RunStatus.NotSupported, "Collector is pending in the roadmap.", []);

        long started = clock.GetTimestamp();
        using var deadline = new CancellationTokenSource(collectorBudget, clock);
        using var requested = CancellationTokenSource.CreateLinkedTokenSource(token, deadline.Token);

        Collection result;
        try
        {
            result = await collector.CollectAsync(requested.Token);
        }
        catch (OperationCanceledException) when (requested.IsCancellationRequested)
        {
            result = new Collection(RunStatus.Cancelled, "Collection acknowledged cancellation.", []);
        }
        catch (UnauthorizedAccessException)
        {
            result = new Collection(RunStatus.AccessDenied, "Read access was denied.", [], "AccessDenied");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Provider exception text can include sensitive values.
            result = new Collection(RunStatus.Failed, "The collector could not complete.", [], "CollectorFailure");
        }

        // Wait for the collector to return so timed-out work cannot overlap the next collector.
        if (token.IsCancellationRequested)
            return new Collection(RunStatus.Cancelled, "Cancelled during collection.", result.Observations);
        if (deadline.IsCancellationRequested || clock.GetElapsedTime(started) >= collectorBudget)
            return new Collection(RunStatus.Partial, "Collector time budget exceeded.", result.Observations, "CollectorTimeout");

        return result;
    }
}
