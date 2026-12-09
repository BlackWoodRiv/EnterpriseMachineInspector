namespace EMI.Application.Analysis;

public enum IisPoolRuntimeState { Unknown, Starting, Started, Stopping, Stopped }
public enum IisPoolRuntimeCoverage { Missing, OutOfWindow, Fresh, Invalid, LimitExceeded }

public readonly record struct IisPoolLifecycleConfiguration(
    IisAutoStartDeclaration AutoStart, TimeSpan? PeriodicRecycleInterval);

public readonly record struct IisPoolRuntimeObservation(
    DateTimeOffset ObservedAt, IisPoolRuntimeState PoolState, IisWorkerSample Worker);

public readonly record struct IisPoolLifecycleResult(
    IisPoolLifecycleConfiguration Configuration, IisPoolRuntimeCoverage Coverage,
    DateTimeOffset? ObservedAtUtc = null, IisPoolRuntimeState? PoolState = null, IisWorkerSample? Worker = null,
    bool PoolStateConflict = false, bool WorkerConflict = false,
    bool HasOldObservation = false, bool HasFutureObservation = false);

/// <summary>Evaluates caller-supplied evidence for one already scoped pool. Does not read IIS or assess site health.</summary>
public static class IisPoolLifecycleEvidence
{
    public const int MaximumObservations = 128;

    /// <summary>
    /// A null periodic interval means unknown; zero explicitly disables interval-based recycling only.
    /// The latest runtime timestamp in the inclusive freshness window is used. A same-time contradiction
    /// leaves only the conflicting axis unknown. Configuration never supplies otherwise missing runtime data.
    /// </summary>
    public static IisPoolLifecycleResult Evaluate(
        IisPoolLifecycleConfiguration configuration, IReadOnlyList<IisPoolRuntimeObservation> observations,
        DateTimeOffset asOf, TimeSpan maximumAge)
    {
        ArgumentNullException.ThrowIfNull(observations);
        ArgumentOutOfRangeException.ThrowIfNegative(maximumAge.Ticks, nameof(maximumAge));
        if (!Enum.IsDefined(configuration.AutoStart) || configuration.PeriodicRecycleInterval < TimeSpan.Zero)
            return new(default, IisPoolRuntimeCoverage.Invalid);
        if (observations.Count > MaximumObservations)
            return new(configuration, IisPoolRuntimeCoverage.LimitExceeded);

        DateTimeOffset? latest = null;
        IisPoolRuntimeState? state = null;
        IisWorkerSample? worker = null;
        bool stateConflict = false, workerConflict = false, old = false, future = false;
        foreach (var sample in observations)
        {
            if (!Enum.IsDefined(sample.PoolState) || !Enum.IsDefined(sample.Worker))
                return new(configuration, IisPoolRuntimeCoverage.Invalid);
            if (sample.ObservedAt > asOf)
            {
                future = true;
                continue;
            }
            if (asOf - sample.ObservedAt > maximumAge)
            {
                old = true;
                continue;
            }

            if (latest is null || sample.ObservedAt > latest.Value)
            {
                latest = sample.ObservedAt;
                state = sample.PoolState;
                worker = sample.Worker;
                stateConflict = workerConflict = false;
            }
            else if (sample.ObservedAt == latest.Value)
            {
                if (state != sample.PoolState) stateConflict = true;
                if (worker != sample.Worker) workerConflict = true;
            }
        }

        if (latest is null)
            return new(configuration, old || future ? IisPoolRuntimeCoverage.OutOfWindow : IisPoolRuntimeCoverage.Missing,
                HasOldObservation: old, HasFutureObservation: future);
        return new(configuration, IisPoolRuntimeCoverage.Fresh, latest.Value.ToUniversalTime(),
            stateConflict ? null : state, workerConflict ? null : worker,
            stateConflict, workerConflict, old, future);
    }
}
