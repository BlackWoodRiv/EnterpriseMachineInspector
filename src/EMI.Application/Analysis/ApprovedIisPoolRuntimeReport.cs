using EMI.Domain;

namespace EMI.Application.Analysis;

public enum IisWorkerSetCoverage { Complete, Unavailable, Denied }
public sealed record IisScopedPoolConfiguration(Guid Scope, Guid Pool, DateTimeOffset DeclaredAt,
    IisPoolLifecycleConfiguration Lifecycle);
public sealed record IisScopedPoolSnapshot(Guid Scope, Guid Pool, DateTimeOffset ObservedAt, IisPoolRuntimeState State,
    IisWorkerSetCoverage WorkerCoverage, IReadOnlyList<Guid> OpaqueWorkers);

/// <summary>Reports approved supplied IIS pool declarations, runtime state and worker links as separate evidence.</summary>
public static class ApprovedIisPoolRuntimeReport
{
    private const int MaximumPools = 32, MaximumSnapshots = 512, MaximumWorkers = 64;
    private const string ConfigSource = "Approved supplied IIS pool declaration";
    private const string RuntimeSource = "Supplied in-window IIS runtime snapshots";
    private const string WorkerSource = "Supplied complete same-time IIS worker inventory";

    public static Collection Project(Guid approvedScope, IReadOnlyList<Guid> approvedPools,
        IReadOnlyList<IisScopedPoolConfiguration> declarations, IReadOnlyList<IisScopedPoolSnapshot> snapshots,
        DateTimeOffset asOf, TimeSpan maximumAge)
    {
        ArgumentNullException.ThrowIfNull(approvedPools);
        ArgumentNullException.ThrowIfNull(declarations);
        ArgumentNullException.ThrowIfNull(snapshots);
        const string coverage = "Approved supplied IIS pool evidence only. No process access, site health, pool activation or live runtime claim.";
        if (approvedScope == Guid.Empty || asOf == default || maximumAge < TimeSpan.Zero || maximumAge > TimeSpan.FromDays(1) ||
            approvedPools.Count is 0 or > MaximumPools || declarations.Count > MaximumSnapshots || snapshots.Count > MaximumSnapshots)
            return new(RunStatus.Partial, coverage, [], "IisPoolScopeOrLimit");
        var approved = approvedPools.ToHashSet();
        if (approved.Count != approvedPools.Count || approved.Contains(Guid.Empty))
            return new(RunStatus.Partial, coverage, [], "IisPoolScopeOrLimit");

        var configured = declarations.Where(item => item is not null && item.Scope == approvedScope && approved.Contains(item.Pool))
            .ToLookup(item => item.Pool);
        var supplied = snapshots.Where(item => item is not null && item.Scope == approvedScope && approved.Contains(item.Pool))
            .ToLookup(item => item.Pool);
        var prepared = new List<(Guid Pool, IisScopedPoolConfiguration? Configuration, string ConfigurationState,
            IisPoolLifecycleResult Runtime, string WorkerState, Guid[]? Workers)>();
        foreach (Guid pool in approvedPools)
        {
            var candidates = configured[pool].Distinct().Take(2).ToArray();
            var config = candidates.Length == 1 && candidates[0].DeclaredAt != default && candidates[0].DeclaredAt <= asOf &&
                Enum.IsDefined(candidates[0].Lifecycle.AutoStart) && !(candidates[0].Lifecycle.PeriodicRecycleInterval < TimeSpan.Zero)
                    ? candidates[0] : null;
            string configState = config is not null ? "Present" : candidates.Length switch
            {
                0 => "Missing", 1 => "Invalid", _ => "Ambiguous"
            };
            var timeline = supplied[pool].ToArray();
            bool invalid = timeline.Any(sample => sample.ObservedAt == default || !Enum.IsDefined(sample.State) ||
                !Enum.IsDefined(sample.WorkerCoverage) || sample.OpaqueWorkers is null ||
                sample.OpaqueWorkers.Count > MaximumWorkers || sample.OpaqueWorkers.Contains(Guid.Empty) ||
                (sample.WorkerCoverage != IisWorkerSetCoverage.Complete && sample.OpaqueWorkers.Count != 0));
            var runtime = invalid
                ? new IisPoolLifecycleResult(default, IisPoolRuntimeCoverage.Invalid)
                : IisPoolLifecycleEvidence.Evaluate(default, timeline.Select(sample =>
                    new IisPoolRuntimeObservation(sample.ObservedAt, sample.State, IisWorkerSample.NotSampled)).ToArray(),
                    asOf, maximumAge);
            Guid[]? workers = null;
            string workerState = runtime.Coverage.ToString();
            if (runtime.ObservedAtUtc is { } latest)
            {
                var sameTime = timeline.Where(sample => sample.ObservedAt == latest).ToArray();
                var first = sameTime[0];
                var keys = first.OpaqueWorkers.ToHashSet();
                if (sameTime.Any(sample => sample.WorkerCoverage != first.WorkerCoverage ||
                    !keys.SetEquals(sample.OpaqueWorkers)))
                    workerState = "Ambiguous";
                else if (first.WorkerCoverage == IisWorkerSetCoverage.Complete)
                {
                    workerState = "Complete";
                    workers = keys.Order().ToArray();
                }
                else workerState = first.WorkerCoverage.ToString();
            }
            prepared.Add((pool, config, configState, runtime, workerState, workers));
        }

        // A simultaneous worker claim cannot belong to two approved pools.
        var conflicting = prepared.Where(item => item.Workers is not null)
            .SelectMany(item => item.Workers!.Select(worker => (item.Runtime.ObservedAtUtc, Worker: worker)))
            .GroupBy(item => item).Where(group => group.Count() > 1).Select(group => group.Key).ToHashSet();
        var rows = new List<Observation>();
        bool incomplete = false;
        foreach (var item in prepared)
        {
            string entity = "iis.pool:" + item.Pool.ToString("N");
            var at = asOf.ToUniversalTime();
            var configAt = item.Configuration?.DeclaredAt.ToUniversalTime() ?? at;
            var runtimeAt = item.Runtime.ObservedAtUtc ?? at;
            string workerState = item.WorkerState;
            Guid[]? workers = item.Workers;
            if (workers is not null && workers.Any(worker => conflicting.Contains((item.Runtime.ObservedAtUtc, worker))))
            {
                workerState = "CrossPoolConflict";
                workers = null;
            }
            var configuration = item.Configuration?.Lifecycle;
            var poolState = item.Runtime.PoolState is { } state and not IisPoolRuntimeState.Unknown ? state.ToString() : null;
            incomplete |= item.ConfigurationState != "Present" || configuration?.PeriodicRecycleInterval is null ||
                configuration?.AutoStart is null or IisAutoStartDeclaration.Unknown || poolState is null || workers is null;
            Add("configurationCoverage", item.ConfigurationState, ConfigSource, configAt, "Configured");
            Add("autoStartDeclaration", configuration?.AutoStart.ToString(), ConfigSource, configAt, "Configured");
            Add("configuredRecycleSeconds", configuration?.PeriodicRecycleInterval is { } interval
                ? (decimal)interval.Ticks / TimeSpan.TicksPerSecond : null, ConfigSource, configAt, "Configured");
            Add("runtimeCoverage", item.Runtime.Coverage.ToString(), RuntimeSource, runtimeAt, "Observed");
            Add("observedPoolState", poolState, RuntimeSource, runtimeAt, "Observed");
            Add("runtimeStateConflict", item.Runtime.Coverage == IisPoolRuntimeCoverage.Fresh
                ? item.Runtime.PoolStateConflict : null, RuntimeSource, runtimeAt, "Observed");
            Add("workerCoverage", workerState, WorkerSource, runtimeAt, "Observed");
            Add("observedWorkerCount", workers?.Length, WorkerSource, runtimeAt, "Observed");
            if (workers is not null)
                for (int i = 0; i < workers.Length; i++)
                    Add("workerReference" + (i + 1).ToString(System.Globalization.CultureInfo.InvariantCulture),
                        workers[i].ToString("N"), WorkerSource, runtimeAt, "Observed");

            void Add(string field, object? value, string source, DateTimeOffset when, string kind) =>
                rows.Add(new(entity, field, value, source, when, ValueStatus: value is null ? "Unresolved" : "Present",
                    EvidenceType: kind, Classification: DataClassification.Restricted));
        }
        return new(incomplete ? RunStatus.Partial : RunStatus.Success, coverage, rows.AsReadOnly());
    }
}
