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
    internal static async Task RunAsync(Action<bool, string> check)
    {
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
                new[] {scope, clock, instance}.All(identifier => !html.Contains(identifier.ToString("N"), StringComparison.Ordinal) &&
                    !json.Contains(identifier.ToString("N"), StringComparison.Ordinal)),
                "Reports clarify process I/O scope and do not export process identities or scope identifiers.");
        }
        finally { directory.Delete(recursive: true); }
    }
}
