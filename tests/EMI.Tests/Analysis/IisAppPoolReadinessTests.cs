using EMI.Reporting;
using EMI.Domain;
using System.Text.Json;
using EMI.Application.Analysis;

internal static class IisAppPoolReadinessTests
{
    internal static void Run(Action<bool, string> check)
    {
        CheckApprovedPoolRuntime(check);
        static Guid Key(int number) => new(number, 0, 0, new byte[8]);
        var site = Key(1);
        var pool = Key(2);
        var pair = new IisExpectedPoolAssignment(site, pool);
        var present = new IisPoolAssignmentObservation(site, pool, IisPoolAssignmentOutcome.Present);
        var other = new IisExpectedPoolAssignment(site, Key(3));
        check(IisAppPoolReadiness.Evaluate([pair, other], [present, present with { PoolKey = other.PoolKey }]) is
            { State: IisAppPoolReadinessState.Satisfied, Expected: 2, Satisfied: 2 },
            "Two expected pairs from the same site can each be satisfied");
        check(IisAppPoolReadiness.Evaluate([pair], [present with { PoolKey = other.PoolKey }]) is
            { State: IisAppPoolReadinessState.Unknown, Missing: 1, Unsatisfied: 0 },
            "An unrelated assignment cannot satisfy or disprove an expected pair");
        check(IisAppPoolReadiness.Evaluate([pair, other], [present with { Outcome = IisPoolAssignmentOutcome.Absent }]) is
            { State: IisAppPoolReadinessState.Unsatisfied, Unsatisfied: 1, Missing: 1 },
            "Explicit absent evidence stays distinct from a missing result");
        check(IisAppPoolReadiness.Evaluate([pair], [present, present]) is
            { State: IisAppPoolReadinessState.Unknown, Satisfied: 0, Ambiguous: 1 } &&
            IisAppPoolReadiness.Evaluate([pair], [present, present with { Outcome = IisPoolAssignmentOutcome.Absent }]) is
            { State: IisAppPoolReadinessState.Unknown, Unsatisfied: 0, Ambiguous: 1 },
            "Repeated and conflicting observations are ambiguous");
        check(IisAppPoolReadiness.Evaluate([pair], [present with { Outcome = IisPoolAssignmentOutcome.Unavailable }]) is
            { State: IisAppPoolReadinessState.Unknown, Unavailable: 1 } &&
            IisAppPoolReadiness.Evaluate([pair], [present with { Outcome = IisPoolAssignmentOutcome.Ambiguous }]) is
            { State: IisAppPoolReadinessState.Unknown, Ambiguous: 1 },
            "Explicit unavailable and ambiguous outcomes remain distinct");
        check(IisAppPoolReadiness.Evaluate([], [present]) is { State: IisAppPoolReadinessState.NoExpectations, Expected: 0 },
            "An empty expectation set does not satisfy readiness");
        check(IisAppPoolReadiness.Evaluate([pair, pair], [present]).State == IisAppPoolReadinessState.InvalidInput &&
            IisAppPoolReadiness.Evaluate([pair with { PoolKey = Guid.Empty }], [present]).State ==
            IisAppPoolReadinessState.InvalidInput, "Duplicate or empty expected identifiers are rejected");
        check(IisAppPoolReadiness.Evaluate([pair], [present, present with { SiteKey = Guid.Empty }]).State ==
            IisAppPoolReadinessState.InvalidInput &&
            IisAppPoolReadiness.Evaluate([pair], [present with { Outcome = (IisPoolAssignmentOutcome)99 }]).State ==
            IisAppPoolReadinessState.InvalidInput, "Malformed evidence cannot establish readiness");
        check(IisAppPoolReadiness.Evaluate([pair], Enumerable.Repeat(present, IisAppPoolReadiness.MaximumObservations + 1)) is
            { State: IisAppPoolReadinessState.LimitExceeded, Ambiguous: 0 } &&
            IisAppPoolReadiness.Evaluate(
                Enumerable.Range(1, IisAppPoolReadiness.MaximumExpectations + 1).Select(i => new IisExpectedPoolAssignment(site, Key(i))), []) is
            { State: IisAppPoolReadinessState.LimitExceeded, Expected: 0 },
            "Both input bounds reject oversized evidence without reporting partial counts");
    }

    private static void CheckApprovedPoolRuntime(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), foreign = Guid.NewGuid(), pool = Guid.NewGuid(), other = Guid.NewGuid(),
            worker = Guid.NewGuid(), unknownWorker = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.FromHours(3.5));
        var configured = new IisScopedPoolConfiguration(scope, pool, now.AddMinutes(-3),
            new(IisAutoStartDeclaration.Disabled, TimeSpan.FromMinutes(40)));
        var empty = configured with { Pool = other, Lifecycle = new(IisAutoStartDeclaration.Enabled, TimeSpan.Zero) };
        var running = new IisScopedPoolSnapshot(scope, pool, now.AddMinutes(-1), IisPoolRuntimeState.Started,
            IisWorkerSetCoverage.Complete, [worker, worker]);
        var stopped = new IisScopedPoolSnapshot(scope, other, running.ObservedAt, IisPoolRuntimeState.Stopped,
            IisWorkerSetCoverage.Complete, []);
        Collection Project(IReadOnlyList<IisScopedPoolConfiguration> configs, params IisScopedPoolSnapshot[] samples) =>
            ApprovedIisPoolRuntimeReport.Project(scope, [pool, other], configs, samples, now, TimeSpan.FromMinutes(5));
        Observation Get(Collection report, Guid id, string field) => report.Observations.Single(row =>
            row.Entity == "iis.pool:" + id.ToString("N") && row.Field == field);

        var valid = Project([configured, empty], running, stopped,
            running with { Scope = foreign, OpaqueWorkers = [unknownWorker] });
        check(valid.Status == RunStatus.Success &&
            Get(valid, pool, "configuredRecycleSeconds") is { Value: 2400m, EvidenceType: "Configured" } &&
            Get(valid, pool, "configuredRecycleSeconds").ObservedAtUtc == configured.DeclaredAt.ToUniversalTime() &&
            Get(valid, pool, "observedPoolState") is { Value: "Started", EvidenceType: "Observed" } &&
            Get(valid, pool, "observedWorkerCount").Value is 1 &&
            Get(valid, pool, "workerReference1").Value is string reference && reference == worker.ToString("N") &&
            Get(valid, other, "observedWorkerCount").Value is 0,
            "Approved separate pool, recycle, runtime and worker-link rows preserve clocks and known empty inventories.");
        var conflicted = Project([configured, empty], running, stopped,
            running with { OpaqueWorkers = [unknownWorker] });
        var crossPool = Project([configured, empty], running, stopped with { OpaqueWorkers = [worker] });
        var stateConflict = Project([configured, empty], running, stopped, running with { State = IisPoolRuntimeState.Stopping });
        check(Get(conflicted, pool, "workerCoverage").Value is "Ambiguous" &&
            Get(conflicted, pool, "observedPoolState").Value is "Started" &&
            Get(crossPool, pool, "workerCoverage").Value is "CrossPoolConflict" &&
            Get(crossPool, other, "observedWorkerCount").Value is null &&
            Get(stateConflict, pool, "observedPoolState").Value is null &&
            Get(stateConflict, pool, "observedWorkerCount").Value is 1,
            "Worker, runtime state and simultaneous cross-pool contradictions never overwrite each other.");
        var stale = Project([configured, empty], running with { ObservedAt = now.AddHours(-1) },
            stopped with { WorkerCoverage = IisWorkerSetCoverage.Denied });
        var unapproved = ApprovedIisPoolRuntimeReport.Project(Guid.Empty, [pool], [configured], [running], now, TimeSpan.Zero);
        check(stale.Status == RunStatus.Partial &&
            Get(stale, pool, "runtimeCoverage").Value is "OutOfWindow" &&
            Get(stale, pool, "autoStartDeclaration").Value is "Disabled" &&
            Get(stale, other, "workerCoverage").Value is "Denied" &&
            Get(stale, other, "observedWorkerCount").Value is null &&
            unapproved is { ErrorCode: "IisPoolScopeOrLimit", Observations.Count: 0 },
            "Stale and denied samples cannot fabricate zero workers, and invalid scope returns no declaration.");
        var directory = Directory.CreateTempSubdirectory("emi-approved-iis-pools-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, valid.Status,
                [new(Guid.NewGuid(), new("11", "IIS"), now, now, 0, valid)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("workerReference1", StringComparison.Ordinal) &&
                html.Contains("No process access", StringComparison.Ordinal) &&
                new[] { scope, foreign, unknownWorker }.All(identifier => !html.Contains(identifier.ToString("N"),
                    StringComparison.Ordinal) && !json.Contains(identifier.ToString("N"), StringComparison.Ordinal)),
                "Standard bundles keep only approved opaque worker links and show no live runtime claim.");
        }
        finally { directory.Delete(recursive: true); }
    }
}
