using EMI.Application.Analysis;

internal static class PoolLifecycleCases
{
    internal static int Run(Action<bool, string> check)
    {
        var asOf = DateTimeOffset.UnixEpoch.AddHours(1);
        var age = TimeSpan.FromMinutes(2);
        var config = new IisPoolLifecycleConfiguration(IisAutoStartDeclaration.Enabled, TimeSpan.FromMinutes(20));
        var inactive = new IisPoolRuntimeObservation(asOf, IisPoolRuntimeState.Stopped, IisWorkerSample.NoWorkerObserved);
        var running = new IisPoolRuntimeObservation(asOf - age, IisPoolRuntimeState.Started, IisWorkerSample.RunningObserved);

        var missing = IisPoolLifecycleEvidence.Evaluate(config, [], asOf, age);
        check(missing is { Coverage: IisPoolRuntimeCoverage.Missing, PoolState: null, Worker: null, ObservedAtUtc: null } &&
                missing.Configuration == config,
            "Enabled auto-start and recycling do not establish any runtime state.");
        check(IisPoolLifecycleEvidence.Evaluate(config, [inactive], asOf, age) is
            { Coverage: IisPoolRuntimeCoverage.Fresh, PoolState: IisPoolRuntimeState.Stopped, Worker: IisWorkerSample.NoWorkerObserved },
            "An explicitly sampled inactive pool remains stopped despite the enabled auto-start declaration.");
        check(IisPoolLifecycleEvidence.Evaluate(config, [running with { ObservedAt = running.ObservedAt.ToOffset(TimeSpan.FromHours(2)) }], asOf, age)
                .ObservedAtUtc is { } time && time == asOf - age && time.Offset == TimeSpan.Zero,
            "The exact lower freshness boundary is included and projected in UTC.");
        check(IisPoolLifecycleEvidence.Evaluate(config,
            [running with { ObservedAt = running.ObservedAt.AddTicks(-1) }, inactive with { ObservedAt = asOf.AddTicks(1) }],
            asOf, age) is { Coverage: IisPoolRuntimeCoverage.OutOfWindow, HasOldObservation: true, HasFutureObservation: true, PoolState: null, Worker: null },
            "Old and future observations are explicitly rejected without inferring worker absence.");
        check(IisPoolLifecycleEvidence.Evaluate(config, [running, inactive, inactive], asOf, age) ==
                IisPoolLifecycleEvidence.Evaluate(config, [inactive, running], asOf, age),
            "Latest fresh observations are order independent and exact duplicates do not create a conflict.");
        check(IisPoolLifecycleEvidence.Evaluate(config, [inactive, inactive with { PoolState = IisPoolRuntimeState.Starting }], asOf, age)
            is { PoolStateConflict: true, PoolState: null, WorkerConflict: false, Worker: IisWorkerSample.NoWorkerObserved },
            "Conflicting same-time pool state cannot erase consistent worker evidence.");
        check(IisPoolLifecycleEvidence.Evaluate(config, [inactive, inactive with { Worker = IisWorkerSample.Unavailable }], asOf, age)
            is { WorkerConflict: true, Worker: null, PoolStateConflict: false, PoolState: IisPoolRuntimeState.Stopped },
            "Same-time worker contradictions do not erase consistent pool state.");
        check(IisPoolLifecycleEvidence.Evaluate(config, [running, inactive with { Worker = IisWorkerSample.Unavailable }], asOf, age)
            is { WorkerConflict: false, Worker: IisWorkerSample.Unavailable, PoolState: IisPoolRuntimeState.Stopped },
            "Unavailable latest worker data never borrows the older running sample.");
        check(IisPoolLifecycleEvidence.Evaluate(config with { PeriodicRecycleInterval = null }, [], asOf, age)
                .Configuration.PeriodicRecycleInterval is null &&
            IisPoolLifecycleEvidence.Evaluate(config with { PeriodicRecycleInterval = TimeSpan.Zero }, [], asOf, age)
                .Configuration.PeriodicRecycleInterval == TimeSpan.Zero,
            "An unknown recycle interval differs from a disabled interval.");
        check(IisPoolLifecycleEvidence.Evaluate(config, [inactive, running with { Worker = (IisWorkerSample)99 }], asOf, age)
                is { Coverage: IisPoolRuntimeCoverage.Invalid, ObservedAtUtc: null, PoolState: null } &&
            IisPoolLifecycleEvidence.Evaluate(config, Enumerable.Repeat(inactive, IisPoolLifecycleEvidence.MaximumObservations + 1).ToArray(), asOf, age)
                is { Coverage: IisPoolRuntimeCoverage.LimitExceeded, ObservedAtUtc: null, Worker: null },
            "Invalid and excessive inputs fail closed without partial runtime output.");
        return 10;
    }
}
