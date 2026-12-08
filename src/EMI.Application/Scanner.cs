using System.Diagnostics;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application;

public sealed class Scanner(IEnumerable<ICollector> collectors, TimeProvider clock)
{
    private readonly Dictionary<string, ICollector> registry =
        collectors.ToDictionary(collector => collector.Descriptor.Id, StringComparer.Ordinal);

    public async Task<ScanReport> ScanAsync(
        string machineId, string profile, IReadOnlyList<CollectorDescriptor> plan,
        CancellationToken cancellationToken)
    {
        var started = clock.GetUtcNow();
        var runs = new List<CollectorRun>();
        foreach (var descriptor in plan)
        {
            var runStarted = clock.GetUtcNow();
            var timer = Stopwatch.StartNew();
            var result = await RunAsync(descriptor, cancellationToken);
            runs.Add(new CollectorRun(Guid.NewGuid(), descriptor, runStarted, clock.GetUtcNow(),
                timer.Elapsed.TotalMilliseconds, result));
        }

        var status = cancellationToken.IsCancellationRequested || runs.Any(run => run.Result.Status == RunStatus.Cancelled)
            ? RunStatus.Cancelled
            : runs.All(run => run.Result.Status == RunStatus.Success) ? RunStatus.Success : RunStatus.Partial;
        return new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), machineId, profile,
            started, clock.GetUtcNow(), status, runs);
    }

    private async Task<Collection> RunAsync(CollectorDescriptor descriptor, CancellationToken token)
    {
        if (token.IsCancellationRequested)
            return new Collection(RunStatus.Cancelled, "Cancelled before collection.", []);
        if (!registry.TryGetValue(descriptor.Id, out var collector))
            return new Collection(RunStatus.NotSupported, "Collector is pending in the roadmap.", []);

        try
        {
            return await collector.CollectAsync(token);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            return new Collection(RunStatus.Cancelled, "Cancelled during collection.", []);
        }
        catch (UnauthorizedAccessException)
        {
            return new Collection(RunStatus.AccessDenied, "Read access was denied.", [], "AccessDenied");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Provider exception text can include sensitive values.
            return new Collection(RunStatus.Failed, "The collector could not complete.", [], "CollectorFailure");
        }
    }
}
