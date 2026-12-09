using EMI.Domain;

namespace EMI.Application.Analysis;

/// <summary>Reports declarations and sampled pool/worker state separately from site health.</summary>
public static class IisPoolLifecycleReportEvidence
{
    public static Collection Project(IisPoolLifecycleConfiguration configuration,
        IReadOnlyList<IisPoolRuntimeObservation> observations, DateTimeOffset asOf, TimeSpan maximumAge)
    {
        var result = IisPoolLifecycleEvidence.Evaluate(configuration, observations, asOf, maximumAge);
        var at = asOf.ToUniversalTime();
        const string configured = "iis.pool.configuration", runtime = "iis.pool.runtime";
        Observation Field(string scope, string field, object? value, string? unit = null) =>
            new(scope, field, value, scope == configured ? "Supplied IIS pool declaration" : "Supplied scoped IIS runtime sample",
                at, unit, value is null ? "Unresolved" : "Present", scope == configured ? "Configured" : "Inferred");

        var period = result.Configuration.PeriodicRecycleInterval;
        bool? periodicEnabled = period is { } known ? known > TimeSpan.Zero : null;
        bool? autoStart = result.Configuration.AutoStart switch
        {
            IisAutoStartDeclaration.Enabled => true,
            IisAutoStartDeclaration.Disabled => false,
            _ => null
        };
        bool? presentWorker = result.Worker switch
        {
            IisWorkerSample.RunningObserved => true,
            IisWorkerSample.NoWorkerObserved => false,
            _ => null
        };
        string? poolState = result.PoolState is { } state and not IisPoolRuntimeState.Unknown ? state.ToString() : null;
        bool canAssessFreshness = result.Coverage is IisPoolRuntimeCoverage.Fresh or IisPoolRuntimeCoverage.OutOfWindow;
        return new(RunStatus.Partial, "One scoped IIS pool. Configuration is not proof of running workers or site health.",
            Array.AsReadOnly(new[]
            {
                Field(configured, "autoStartConfigured", autoStart),
                Field(configured, "periodicRecycleConfigured", periodicEnabled),
                Field(configured, "periodicRecycleInterval", period is { } duration
                    ? (decimal)duration.Ticks / TimeSpan.TicksPerSecond : null, "seconds"),
                Field(runtime, "runtimeCoverage", result.Coverage.ToString()),
                Field(runtime, "sampledAtUtc", result.ObservedAtUtc),
                Field(runtime, "poolStateObserved", poolState),
                Field(runtime, "workerEvidence", result.Worker?.ToString()),
                Field(runtime, "workerObserved", presentWorker),
                Field(runtime, "poolStateConflict", result.Coverage == IisPoolRuntimeCoverage.Fresh ? result.PoolStateConflict : null),
                Field(runtime, "workerConflict", result.Coverage == IisPoolRuntimeCoverage.Fresh ? result.WorkerConflict : null),
                Field(runtime, "hasOldObservation", canAssessFreshness ? result.HasOldObservation : null),
                Field(runtime, "hasFutureObservation", canAssessFreshness ? result.HasFutureObservation : null)
            }));
    }
}
