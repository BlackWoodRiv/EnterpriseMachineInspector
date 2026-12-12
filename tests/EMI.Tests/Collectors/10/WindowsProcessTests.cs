using EMI.Application;
using EMI.Reporting;
using EMI.Application.Analysis;
using System.Text.Json;
using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;
using Entry = EMI.Infrastructure.Windows.Collectors.WindowsProcessCollector.ProcessEntry;
using Snapshot = EMI.Infrastructure.Windows.Collectors.WindowsProcessCollector.ProcessSnapshot;

internal static class WindowsProcessTests
{
    private static async Task CheckApprovedNativeProcessIdentityAsync(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero);
        var creation = now.AddSeconds(-1);
        var clock = new ProcessIdentityFixtureClock(now);
        check(ApprovedWindowsProcessIdentityCollector.Matches(creation.ToFileTime(), creation) &&
            !ApprovedWindowsProcessIdentityCollector.Matches(creation.ToFileTime() + 1, creation) &&
            !ApprovedWindowsProcessIdentityCollector.Matches(creation.ToFileTime(), creation.ToOffset(TimeSpan.FromHours(1))),
            "PID alone is never sufficient and creation verification requires the exact UTC instant");
        check(ApprovedWindowsProcessIdentityCollector.DecodeMachine(0x014c, 0x8664) is { Value: "X86" } &&
            ApprovedWindowsProcessIdentityCollector.DecodeMachine(0, 0xaa64) is { Value: "Arm64" } &&
            ApprovedWindowsProcessIdentityCollector.DecodeMachine(0, 0) is { Status: "Unresolved", Value: null },
            "Reported process architecture prefers the guest and does not infer unknown machines");
        int reads = 0;
        var collector = new ApprovedWindowsProcessIdentityCollector(987654, creation, now, clock, (pid, at, token) =>
        {
            token.ThrowIfCancellationRequested();
            reads++;
            check(pid == 987654 && at == creation, "Provider receives only the explicitly scoped process pair");
            return new("Matched", new("Present", "X64"), new("NotAccessible"));
        });
        var result = await collector.CollectAsync(default);
        check(result.Observations.Any(r => r is { Field: "imageArchitecture", Value: "X64" }) &&
            result.Observations.Any(r => r is { Field: "ownerClass", ValueStatus: "NotAccessible", Value: null }) &&
            !JsonSerializer.Serialize(result, ReportWriter.Json).Contains("987654", StringComparison.Ordinal),
            "An inaccessible owner does not hide architecture and no scope identifier leaves the collector");
        var old = new ApprovedWindowsProcessIdentityCollector(987654, now.AddMinutes(-3), now.AddMinutes(-2), clock, (_, _, _) =>
        {
            reads++;
            return ApprovedWindowsProcessIdentityCollector.Identity.Unavailable("Unresolved");
        });
        check((await old.CollectAsync(default)).Observations.All(r => r.Value is null || object.Equals(r.Value, "NotCollected")) &&
            reads == 1, "Expired process identity cannot invoke the provider");
    }

    private static async Task CheckScopedProcessIdentityAsync(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 10, 4, 0, 0, TimeSpan.Zero);
        var scope = new ApprovedProcessIdentityScope(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(),
            now.AddMinutes(-1), now.AddMinutes(1));
        var clock = new ProcessIdentityFixtureClock(now);
        const ProcessIdentityCoverage observed = ProcessIdentityCoverage.Observed;
        var architecture = new SuppliedProcessIdentityFact<SuppliedProcessImageArchitecture>(scope.Scope,
            scope.Snapshot, scope.ProcessInstance, now, observed, SuppliedProcessImageArchitecture.Arm64);
        var owner = new SuppliedProcessIdentityFact<SuppliedProcessOwnerClass>(scope.Scope,
            scope.Snapshot, scope.ProcessInstance, now, observed, SuppliedProcessOwnerClass.ServiceAccount);
        var inputs = new SuppliedProcessIdentityInputs(architecture, owner);
        int reads = 0;
        ValueTask<SuppliedProcessIdentityInputs> Supply(ApprovedProcessIdentityScope _, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            reads++;
            return ValueTask.FromResult(inputs);
        }
        check((await new ScopedProcessIdentityCollector(scope with { ExpiresAt = now }, Supply, clock)
            .CollectAsync(default)).Status == RunStatus.Skipped && reads == 0,
            "An expired process identity scope cannot invoke a provider.");

        var collector = new ScopedProcessIdentityCollector(scope, Supply, clock);
        foreach (var (sample, expected) in new (SuppliedProcessIdentityFact<SuppliedProcessOwnerClass>?, string)[]
        {
            (null, "NotCollected"),
            (owner with { Value = null, Coverage = ProcessIdentityCoverage.AccessDenied }, "NotAccessible"),
            (owner with { Value = null, Coverage = ProcessIdentityCoverage.Unsupported }, "NotSupported"),
            (owner with { Value = null, Coverage = ProcessIdentityCoverage.Unavailable }, "Unavailable"),
            (owner with { Coverage = ProcessIdentityCoverage.Unavailable }, "InvalidEvidence"),
            (owner with { ProcessInstance = Guid.NewGuid() }, "ScopeMismatch"),
            (owner with { Snapshot = Guid.NewGuid() }, "ScopeMismatch"),
            (owner with { CapturedAt = now.AddTicks(1) }, "OutsideCaptureWindow"),
            (owner with { Value = (SuppliedProcessOwnerClass)99 }, "InvalidEvidence")
        })
        {
            inputs = new(architecture, sample);
            var report = await collector.CollectAsync(default);
            check(report.Observations.Any(row => row is { Field: "imageArchitecture", Value: "Arm64" }) &&
                report.Observations.Any(row => row.Field == "ownerClass" && row.Value is null && row.ValueStatus == expected),
                "Missing, unobtainable, foreign-instance and invalid ownership facts do not override image architecture.");
        }

        inputs = new(architecture with { Coverage = ProcessIdentityCoverage.Unavailable, Value = null, CapturedAt = now.AddSeconds(-1) }, owner);
        var unavailable = await collector.CollectAsync(default);
        check(unavailable.Observations.Any(row => row is { Field: "imageArchitecture", ValueStatus: "Unavailable", Value: null } &&
                row.ObservedAtUtc == now.AddSeconds(-1)) &&
            unavailable.Observations.Any(row => row is { Field: "ownerClass", Value: "ServiceAccount" }) &&
            unavailable.Observations.Any(row => row is { Field: "identityPairCoverage", Value: "IndependentEvidenceOnly" }),
            "The architecture source retains its own unavailable status and capture timestamp without erasing ownership.");
        inputs = new(architecture, owner);
        check((await collector.CollectAsync(default)).Observations.Any(row => row is { Field: "identityPairCoverage", Value: "Matched" }),
            "A supplied identity pair may match only valid fields from the same authorized scope, snapshot and instance.");
        inputs = new(architecture, owner with { Snapshot = Guid.NewGuid() });
        var mismatched = await collector.CollectAsync(default);
        check(mismatched.Observations.Any(row => row is { Field: "identityPairCoverage", Value: "ScopeMismatch" }) &&
            mismatched.Observations.Any(row => row is { Field: "imageArchitecture", Value: "Arm64" }),
            "Foreign snapshot provenance prevents pairing without removing the independently verified classification.");
        inputs = new(architecture with { CapturedAt = now.AddMinutes(-2) }, owner);
        var wider = new ScopedProcessIdentityCollector(scope with { StartsAt = now.AddMinutes(-3) }, Supply, clock);
        var tooFar = await wider.CollectAsync(default);
        check(tooFar.Observations.Any(row => row is { Field: "identityPairCoverage", Value: "OutsidePairWindow" }) &&
            tooFar.Observations.Any(row => row is { Field: "imageArchitecture", Value: "Arm64" }) &&
            tooFar.Observations.Any(row => row is { Field: "ownerClass", Value: "ServiceAccount" }),
            "Matching tokens do not pair evidence captured too far apart; each approved fact is still reported.");

        inputs = new(architecture with { Coverage = ProcessIdentityCoverage.AccessDenied, Value = null }, owner);
        var scan = await new Scanner(new CollectorRegistry([collector]), clock)
            .ScanAsync("fixture-machine", "custom", [collector.Descriptor], default);
        var folder = Directory.CreateTempSubdirectory("emi-approved-process-identity-");
        try
        {
            ReportWriter.Write(scan, folder);
            var report = ReportValidator.LoadSnapshot(folder);
            string html = File.ReadAllText(Path.Combine(folder.FullName, "index.html"));
            string json = File.ReadAllText(Path.Combine(folder.FullName, "summary.json"));
            check(report is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("ServiceAccount", StringComparison.Ordinal) && json.Contains("ServiceAccount", StringComparison.Ordinal) &&
                html.Contains("NotAccessible", StringComparison.Ordinal) &&
                json.Contains("IndependentEvidenceOnly", StringComparison.Ordinal) &&
                new[] {scope.Scope, scope.Snapshot, scope.ProcessInstance}.All(token =>
                    !html.Contains(token.ToString(), StringComparison.OrdinalIgnoreCase) &&
                    !json.Contains(token.ToString(), StringComparison.OrdinalIgnoreCase)),
                "Restricted HTML/JSON show an owner category despite denied image data without exposing any identity references.");
        }
        finally { folder.Delete(recursive: true); }

        var late = new ScopedProcessIdentityCollector(scope, (request, token) =>
        {
            clock.Utc = scope.ExpiresAt;
            return Supply(request, token);
        }, clock);
        check((await late.CollectAsync(default)) is { ErrorCode: "ProcessIdentityWindowClosed", Observations.Count: 0 },
            "An expired in-flight process identity response cannot be exported.");
    }

    private sealed class ProcessIdentityFixtureClock(DateTimeOffset utc) : TimeProvider
    {
        public DateTimeOffset Utc { get; set; } = utc;
        public override DateTimeOffset GetUtcNow() => Utc;
    }

    internal static async Task RunAsync(Action<bool, string> check)
    {
        await CheckApprovedNativeProcessIdentityAsync(check);
        await CheckScopedProcessIdentityAsync(check);
        CheckApprovedCounterWindow(check);
        var observed = new DateTimeOffset(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);
        var started = observed.AddMinutes(-2);
        var entries = new Entry[]
        {
            new(42, observed, new("Fixture", "Present"), new(started, "Present"), new(1024L, "Present"), new(0L, "Present"),
                new(1234.5, "Present")),
            new(43, observed, new("Restricted", "Present"), new(null, "NotAccessible"), new(null, "Unresolved"),
                new(null, "Unresolved"), new(null, "NotAccessible"))
        };
        var collector = new WindowsProcessCollector(() => true, _ => new Snapshot(entries, true));
        var result = await collector.CollectAsync(default);
        string entity = $"process:42@{started:O}";
        Observation Find(string id, string field) =>
            result.Observations.Single(item => item.Entity == id && item.Field == field);

        check(result.Status == RunStatus.Partial && result.ErrorCode == "ProcessEnumerationLimit",
            "A truncated process snapshot reports the configured coverage limit");
        check(Find(entity, "processId").Value is 42 && Find(entity, "startTimeUtc").Value is DateTimeOffset start &&
            start == started && Find(entity, "name").ObservedAtUtc == observed, "PID and known start time identify snapshot records");
        check(Find(entity, "workingSet") is { Value: 1024L, Unit: "bytes" } &&
            Find(entity, "privateMemory") is { Value: 0L, Unit: "bytes", ValueStatus: "Present" },
            "Working set and private memory remain separate, including measured zero");
        check(Find("process:43", "startTimeUtc") is { Value: null, ValueStatus: "NotAccessible" } &&
            Find("process:43", "workingSet") is { Value: null, ValueStatus: "Unresolved" },
            "Inaccessible start time and a vanished process metric remain distinct");

        check(Find(entity, "totalProcessorTime") is
            { Value: 1234.5, Unit: "milliseconds", Source: "Process.TotalProcessorTime", ValueStatus: "Present" } &&
            Find("process:43", "totalProcessorTime") is { Value: null, ValueStatus: "NotAccessible" },
            "Cumulative CPU duration retains precision, units and an independent access status");

        var coverage = await new WindowsProcessCollector(() => true, _ => new Snapshot([
            entries[0] with { WorkingSet = new(0, "Present") },
            entries[1] with { WorkingSet = new(null, "NotAccessible") },
            entries[0] with { Id = 44, WorkingSet = new(-1, "Present") }
        ], true)).CollectAsync(default);
        Observation Count(string field) => coverage.Observations.Single(item => item.Entity == "process:coverage" && item.Field == field);
        check(Count("sampledProcesses") is { Value: 3, Unit: "count", EvidenceType: "Inferred" } &&
            Count("processSampleTruncated").Value is true && Count("workingSetReported").Value is 1 &&
            Count("workingSetReportedZero").Value is 1 && Count("workingSetDenied").Value is 1 &&
            Count("workingSetUnresolved").Value is 1,
            "Working-set coverage separates observed zero, access denial, and invalid evidence within the bounded sample");
        check(coverage.Observations.Single(item => item.Field == "workingSet" &&
                item.Entity.StartsWith("process:44@", StringComparison.Ordinal)) is
            { Value: null, Unit: "bytes", ValueStatus: "Unresolved" },
            "An invalid negative byte count is never emitted as an observed working set");

        var cpuCoverage = await new WindowsProcessCollector(() => true, _ => new Snapshot([
            entries[0] with { TotalProcessorMilliseconds = new(0, "Present") },
            entries[1] with { TotalProcessorMilliseconds = new(4, "NotAccessible") },
            entries[0] with { Id = 44, TotalProcessorMilliseconds = new(double.NaN, "Present") },
            entries[0] with { Id = 45, TotalProcessorMilliseconds = new(double.PositiveInfinity, "Present") },
            entries[0] with { Id = 46, TotalProcessorMilliseconds = new(-1, "Present") }
        ], false)).CollectAsync(default);
        int CpuCount(string field) => (int)cpuCoverage.Observations.Single(item =>
            item.Entity == "process:coverage" && item.Field == field).Value!;
        var durations = cpuCoverage.Observations.Where(item => item.Field == "totalProcessorTime").ToArray();
        check(CpuCount("totalProcessorTimeReportedZero") == 1 &&
            Find("process:coverage", "totalProcessorTimeReportedZero") is
                { Value: 0, Source: "Process.TotalProcessorTime", Unit: "count", EvidenceType: "Inferred" },
            "An actually observed zero contributes to the same-sample subset without converting unavailable time into zero");
        check(CpuCount("totalProcessorTimeReported") == 1 && CpuCount("totalProcessorTimeDenied") == 1 &&
            CpuCount("totalProcessorTimeUnresolved") == 3 &&
            durations.Count(item => item.Value is 0d && item.ValueStatus == "Present") == 1,
            "CPU-time coverage distinguishes observed zero, access denial, and invalid cumulative values");
        check(durations.Where(item => item.ValueStatus != "Present").All(item => item.Value is null) &&
            durations.All(item => item.Unit == "milliseconds" && item.Source == "Process.TotalProcessorTime"),
            "Nonfinite or denied time never enters the report or becomes a utilization estimate");

        var threadSample = await new WindowsProcessCollector(() => true, _ => new Snapshot([
            entries[0] with { ThreadCount = new(7, "Present") },
            entries[1] with { ThreadCount = new(2, "NotAccessible") },
            entries[0] with { Id = 44, ThreadCount = new(-1, "Present") },
            entries[0] with { Id = 45, ThreadCount = new(0, "Present") },
            entries[0] with { Id = 46 }
        ], false)).CollectAsync(default);
        int ThreadCoverage(string field) => (int)threadSample.Observations.Single(item =>
            item.Entity == "process:coverage" && item.Field == field).Value!;
        var threadCounts = threadSample.Observations.Where(item => item.Field == "threadCount").ToArray();
        check(ThreadCoverage("threadCountReported") == 2 && ThreadCoverage("threadCountDenied") == 1 &&
            ThreadCoverage("threadCountUnresolved") == 2, "Thread evidence counts match the sampled processes");
        check(threadCounts.Any(item => item.Value is 7 && item.ObservedAtUtc == observed) &&
            threadCounts.Any(item => item.Value is 0 && item.ValueStatus == "Present") &&
            threadCounts.Where(item => item.ValueStatus != "Present").All(item => item.Value is null) &&
            threadCounts.All(item => item.Unit == "count" && item.Source == "Process.Threads.Count"),
            "Thread observation preserves zero, source and snapshot time without emitting denied or invalid values");

        var handleSample = await new WindowsProcessCollector(() => true, _ => new Snapshot([
            entries[0] with { HandleCount = new(int.MaxValue, "Present") },
            entries[1] with { HandleCount = new(int.MaxValue, "Present") },
            entries[0] with { Id = 44, HandleCount = new(0, "Present") },
            entries[0] with { Id = 45, HandleCount = new(12, "NotAccessible") },
            entries[0] with { Id = 46, HandleCount = new(-1, "Present") },
            entries[0] with { Id = 47 }
        ], true)).CollectAsync(default);
        Observation HandleCoverage(string field) => handleSample.Observations.Single(item =>
            item.Entity == "process:coverage" && item.Field == field);
        check(HandleCoverage("handleCountReportedProcesses").Value is 3 &&
            HandleCoverage("handleCountDeniedProcesses").Value is 1 &&
            HandleCoverage("handleCountUnresolvedProcesses").Value is 2 &&
            HandleCoverage("handlesInReportedProcessSample") is
                { Value: 4294967294L, Unit: "count", Source: "Process.HandleCount", EvidenceType: "Inferred" } &&
            handleSample.Observations.All(item => item.Entity == "process:coverage" ||
                !item.Field.Contains("handle", StringComparison.OrdinalIgnoreCase)),
            "Handle evidence accounts for reported zero, denial and malformed counts without per-process handle output");
        check(Find("process:coverage", "handlesInReportedProcessSample") is { Value: null, ValueStatus: "Unresolved" },
            "A sample with no readable handle evidence must not report zero handles");

        var unsupported = new WindowsProcessCollector(() => false, _ => throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "10") is WindowsProcessCollector,
            "The process snapshot collector is independently registered and platform-guarded");
    }
    private static void CheckApprovedCounterWindow(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), clock = Guid.NewGuid(), instance = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 9, 20, 0, 0, TimeSpan.FromHours(3.5));
        var previous = new ProcessIoCounters(10, 4, 2, 100, 40, 20);
        var latest = new ProcessIoCounters(14, 6, 4, 200, 80, 40);
        var start = new SuppliedProcessCounterEvidence(scope, clock, now.AddSeconds(-2),
            new(100, new(42, instance, 0), previous));
        var end = new SuppliedProcessCounterEvidence(scope, clock, now,
            new(100 + TimeSpan.TicksPerSecond * 2, new(42, instance, TimeSpan.TicksPerSecond / 2), latest));
        Collection Project(SuppliedProcessCounterEvidence? first, SuppliedProcessCounterEvidence? second, int? processors = 2) =>
            ApprovedProcessCounterWindowReport.Project(scope, clock, now, first, second, processors);
        Observation Get(Collection report, string field) => report.Observations.Single(row => row.Field == field);

        var valid = Project(start, end);
        check(valid.Status == RunStatus.Success &&
            Get(valid, "processorTimeDelta") is { Value: 500m, Unit: "milliseconds" } &&
            Get(valid, "machineCpuCapacityUsed") is { Value: 12.5m, Unit: "percent" } &&
            Get(valid, "deltaAllDeviceReadBytes") is { Value: 100UL, Unit: "bytes" } &&
            Get(valid, "rateAllDeviceReadBytes") is { Value: 50m, Unit: "bytes/second" } &&
            Get(valid, "deltaAllDeviceReadOperations").Value is 4UL &&
            Get(valid, "rateAllDeviceReadOperations").Value is 2m,
            "Approved process counters preserve cumulative deltas versus rates and account for CPU capacity over elapsed time.");
        var reset = Project(start, end with { Counters = end.Counters with
            { CumulativeIo = latest with { WriteOperations = null, ReadBytes = 10 },
              Process = end.Counters.Process with { CumulativeProcessorTicks = -1 } } }, null);
        check(reset.Status == RunStatus.Partial &&
            Get(reset, "processorTimeDelta").ValueStatus == "InvalidEvidence" &&
            Get(reset, "deltaAllDeviceReadBytes") is { Value: null, ValueStatus: "ResetOrWrap" } &&
            Get(reset, "rateAllDeviceWriteOperations") is { Value: null, ValueStatus: "NotCollected" } &&
            Get(reset, "rateAllDeviceReadOperations").Value is 2m,
            "Unavailable, reset, invalid and independently valid counters retain their distinctions.");
        check(Get(Project(start, end with { Timebase = Guid.NewGuid() }), "windowCoverage").Value is "ScopeMismatch" &&
            Get(Project(start, end with { Counters = end.Counters with
                { Process = end.Counters.Process with { InstanceKey = Guid.NewGuid() } } }), "windowCoverage")
                    .Value is "NoComparableInstanceOrWindow" &&
            Get(Project(start, end with { CapturedAt = now.AddTicks(1) }), "windowCoverage").Value is "InvalidCaptureTime" &&
            Get(Project(null, end), "windowCoverage").Value is "NotCollected",
            "Wrong time bases, process reuse, future and missing snapshots never expose measurements.");
        var invalidCapacity = Project(start, end, 4097);
        var unresolvedCapacity = Project(start, end, null);
        var excessiveCpu = Project(start, end with { Counters = end.Counters with
            { Process = end.Counters.Process with { CumulativeProcessorTicks = 5 * TimeSpan.TicksPerSecond } } });
        check(invalidCapacity.Status == RunStatus.Partial &&
            Get(invalidCapacity, "machineCpuCapacityUsed") is { Value: null, ValueStatus: "InvalidCapacity" } &&
            Get(invalidCapacity, "processorTimeDelta").Value is 500m &&
            Get(invalidCapacity, "ioNormalizationCoverage").Value is "Present" &&
            Get(invalidCapacity, "rateAllDeviceReadBytes").Value is 50m &&
            Get(unresolvedCapacity, "cpuNormalizationCoverage").Value is "CapacityNotCollected" &&
            Get(excessiveCpu, "machineCpuCapacityUsed") is { Value: null, ValueStatus: "ExceedsCapacity" } &&
            Get(excessiveCpu, "rateAllDeviceReadBytes").Value is 50m,
            "An absent, invalid or incompatible CPU denominator cannot suppress or change independent I/O rates.");
        check(Get(reset, "cpuNormalizationCoverage").Value is "InvalidEvidence" &&
            Get(reset, "ioNormalizationCoverage").Value is "Partial",
            "The two normalization branches retain distinct coverage.");
        var noElapsedCapture = Project(start, end with { CapturedAt = start.CapturedAt });
        var contradictory = Project(start with { CapturedAt = now.AddSeconds(-20) }, end);
        var stale = Project(start with { CapturedAt = start.CapturedAt.AddMinutes(-11) },
            end with { CapturedAt = end.CapturedAt.AddMinutes(-11) });
        check(new[] {noElapsedCapture, contradictory, stale}.All(result => result.Status == RunStatus.Partial &&
                Get(result, "processorTimeDelta").Value is 500m &&
                Get(result, "deltaAllDeviceReadBytes").Value is 100UL &&
                Get(result, "machineCpuCapacityUsed").Value is null && Get(result, "rateAllDeviceReadBytes").Value is null) &&
            Get(noElapsedCapture, "normalizationCoverage").Value is "CaptureTimeMismatch" &&
            Get(contradictory, "normalizationCoverage").Value is "CaptureTimeMismatch" &&
            Get(stale, "normalizationCoverage").Value is "StaleWindow",
            "Stale or conflicting timing suppresses normalized attribution while retaining comparable cumulative deltas.");

        var directory = Directory.CreateTempSubdirectory("emi-approved-process-window-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, valid.Status,
                [new(Guid.NewGuid(), new("10", "Processes"), now, now, 0, valid)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("rateAllDeviceReadBytes", StringComparison.Ordinal) &&
                html.Contains("not physical disk I/O", StringComparison.Ordinal) &&
                new[] {scope, clock, instance}.All(identifier =>
                    new[] {identifier.ToString("N"), identifier.ToString("D")}.All(token =>
                        !html.Contains(token, StringComparison.OrdinalIgnoreCase) && !json.Contains(token, StringComparison.OrdinalIgnoreCase))),
                "Reports clarify process I/O scope and do not export process identities or scope identifiers.");
        }
        finally { directory.Delete(recursive: true); }
    }
}
