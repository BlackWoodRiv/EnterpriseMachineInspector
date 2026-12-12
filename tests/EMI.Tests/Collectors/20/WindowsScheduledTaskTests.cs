using EMI.Application;
using EMI.Reporting;
using EMI.Application.Analysis;
using System.Text.Json;
using System.Runtime.InteropServices;
using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;
using Folder = EMI.Infrastructure.Windows.Collectors.WindowsScheduledTaskCollector.FolderSnapshot;
using Entry = EMI.Infrastructure.Windows.Collectors.WindowsScheduledTaskCollector.TaskEntry;

internal static class WindowsScheduledTaskTests
{
    private static async Task CheckScopedTaskFolderCollectorAsync(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 10, 5, 0, 0, TimeSpan.Zero);
        var clock = new TaskFoldersFixtureClock(now);
        var root = Guid.NewGuid();
        var denied = Guid.NewGuid();
        var hidden = Guid.NewGuid();
        var visible = Guid.NewGuid();
        var belowLimit = Guid.NewGuid();
        var roots = new[] {root};
        var approval = new ApprovedTaskFolderScope(Guid.NewGuid(), Guid.NewGuid(), now.AddMinutes(-1),
            now.AddMinutes(1), roots, 1);
        var input = new SuppliedTaskFolderSnapshot(approval.Scope, approval.Snapshot, now,
            [new(root, null, TaskFolderCoverage.Visible), new(denied, root, TaskFolderCoverage.AccessDenied),
             new(hidden, root, TaskFolderCoverage.Hidden), new(visible, root, TaskFolderCoverage.Visible),
             new(belowLimit, visible, TaskFolderCoverage.Visible)]);
        int reads = 0;
        ValueTask<SuppliedTaskFolderSnapshot?> Supply(ApprovedTaskFolderScope _, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            reads++;
            return ValueTask.FromResult<SuppliedTaskFolderSnapshot?>(input);
        }

        var blank = new ScopedTaskFolderCollector(approval with { MaximumDepth = 17 }, Supply, clock);
        check((await blank.CollectAsync(default)).Status == RunStatus.Skipped && reads == 0,
            "An out-of-budget task folder approval does not invoke a provider.");
        var collector = new ScopedTaskFolderCollector(approval, Supply, clock);
        roots[0] = Guid.NewGuid();
        var scan = await new Scanner(new CollectorRegistry([collector]), clock)
            .ScanAsync("fixture-machine", "custom", [collector.Descriptor], default);
        var rows = scan.Runs.Single().Result.Observations;
        check(rows.Any(row => row is { Field: "visibleFolderCount", Value: 2 }) &&
              rows.Any(row => row is { Field: "hiddenFolderCount", Value: 1 }) &&
              rows.Any(row => row is { Field: "accessDeniedFolderCount", Value: 1 }) &&
              rows.Any(row => row is { Field: "depthLimitedVisibleBranches", Value: 1 }) &&
              rows.Any(row => row is { Field: "unvisitedClaimedFolders", Value: 1 }),
            "The immutable approved root and depth retain separate hidden, denied and unvisited coverage.");

        var folder = Directory.CreateTempSubdirectory("emi-approved-task-folders-");
        try
        {
            ReportWriter.Write(scan, folder);
            var report = ReportValidator.LoadSnapshot(folder);
            string html = File.ReadAllText(Path.Combine(folder.FullName, "index.html"));
            string json = File.ReadAllText(Path.Combine(folder.FullName, "summary.json"));
            check(report is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("hiddenFolderCount", StringComparison.Ordinal) &&
                json.Contains("accessDeniedFolderCount", StringComparison.Ordinal) &&
                new[] {approval.Scope, approval.Snapshot, root, denied, hidden, visible, belowLimit}
                    .SelectMany(id => new[] {id.ToString(), id.ToString("N")}).All(token =>
                        !html.Contains(token, StringComparison.OrdinalIgnoreCase) && !json.Contains(token, StringComparison.OrdinalIgnoreCase)),
                "Standard restricted HTML/JSON contain only folder counts and no control or folder references.");
        }
        finally { folder.Delete(recursive: true); }

        var original = input;
        input = original with { Snapshot = Guid.NewGuid() };
        check((await collector.CollectAsync(default)) is { ErrorCode: "TaskFolderSnapshotMismatch", Observations.Count: 0 },
            "A foreign folder snapshot cannot project into a report.");
        input = original with { Claims = Enumerable.Repeat(original.Claims[0], 1025).ToArray() };
        check((await collector.CollectAsync(default)) is { ErrorCode: "TaskFolderEvidenceLimitExceeded", Observations.Count: 0 },
            "An over-budget hierarchy is not treated as an empty successful scan.");
        input = original;
        var late = new ScopedTaskFolderCollector(approval with { ApprovedRoots = [root] }, (request, token) =>
        {
            clock.Utc = approval.ExpiresAt;
            return Supply(request, token);
        }, clock);
        check((await late.CollectAsync(default)) is { ErrorCode: "TaskFolderScopeExpired", Observations.Count: 0 },
            "Scope expiry during the provider step prevents exporting supplied folders.");
    }

    private static async Task CheckApprovedNativeFolderScopeAsync(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero);
        var clock = new TaskFoldersFixtureClock(now);
        const string root = @"\Fixture";
        var paths = new[] { root, root + @"\Denied", root + @"\Denied\Child",
            root + @"\Visible", root + @"\Visible\Deep" };
        var calls = new List<string>();
        var scoped = new ApprovedTaskFolderCollector(root, paths, 2, now, now.AddMinutes(1), clock,
            () => true, (path, token) =>
            {
                token.ThrowIfCancellationRequested();
                calls.Add(path);
                return path.EndsWith("Denied", StringComparison.Ordinal) ? new("AccessDenied") :
                    path.EndsWith("Deep", StringComparison.Ordinal) ? new("Visible", 5, 3) : new("Visible", 2, 3);
            });
        paths[1] = @"\Outside";
        var result = await scoped.CollectAsync(default);
        Observation Field(string field) => result.Observations.Single(row => row.Field == field);
        check(result.Status == RunStatus.Partial && calls.Count == 4 &&
            !calls.Any(path => path.EndsWith(@"Denied\Child", StringComparison.Ordinal) || path == @"\Outside") &&
            Field("accessDeniedFolderCount").Value is 1 && Field("blockedDescendantCount").Value is 1 &&
            Field("visibleFolderCount").Value is 3 && Field("hiddenCountUnavailableFolderCount").Value is 1 &&
            Field("sampleVisibleTaskCount").Value is 4L && Field("sampleHiddenTaskCountDifference").Value is 2L,
            "Approved paths are frozen; denied branches are not opened and incoherent counts remain unknown.");
        check(result.Observations.All(row => row.Classification == DataClassification.Restricted &&
            !row.Entity.Contains(root, StringComparison.Ordinal) && !row.Source.Contains(root, StringComparison.Ordinal)),
            "Folder names and task identities are excluded from aggregate evidence.");
        calls.Clear();
        var shallow = new ApprovedTaskFolderCollector(root, [root, root + @"\Visible"], 0, now, now.AddMinutes(1),
            clock, () => true, (path, _) => { calls.Add(path); return new("Visible", 0, 0); });
        var limited = await shallow.CollectAsync(default);
        check(calls.SequenceEqual([root]) && limited.Observations.Any(row =>
            row is { Field: "depthLimitedFolderCount", Value: 1 }), "Depth limit prevents child reads.");
        clock.Utc = now.AddMinutes(1);
        calls.Clear();
        check((await scoped.CollectAsync(default)).Status == RunStatus.Skipped && calls.Count == 0,
            "Expired approval prevents folder access.");
        clock.Utc = now;
        var late = new ApprovedTaskFolderCollector(root, [root], 0, now, now.AddMinutes(1), clock,
            () => true, (_, _) => { clock.Utc = now.AddMinutes(1); return new("Visible", 1, 1); });
        check((await late.CollectAsync(default)) is { ErrorCode: "TaskFolderScopeExpired", Observations.Count: 0 },
            "Expired in-flight scope prevents report output.");
        foreach (var invalid in new[] { new[] { root, @"\Outside" }, new[] { root, root + @"\..\Other" },
            new[] { root, root + @"\Missing\Child" }, new[] { root, root } })
        {
            bool refused = false;
            try { _ = new ApprovedTaskFolderCollector(root, invalid, 2, now, now.AddMinutes(1)); }
            catch (ArgumentException) { refused = true; }
            check(refused, "Unconnected, ambiguous or noncanonical paths are rejected.");
        }
    }

    private sealed class TaskFoldersFixtureClock(DateTimeOffset utc) : TimeProvider
    {
        public DateTimeOffset Utc { get; set; } = utc;
        public override DateTimeOffset GetUtcNow() => Utc;
    }

    internal static async Task RunAsync(Action<bool, string> check)
    {
        await CheckScopedTaskFolderCollectorAsync(check);
        await CheckApprovedNativeFolderScopeAsync(check);
        CheckApprovedTaskScheduleAndExecution(check);
        CheckApprovedTaskDeclarations(check);
        var collector = new WindowsScheduledTaskCollector(() => true, _ =>
        [
            new Folder(@"\", [new Entry(@"\Fixture", false, 1), new Entry(@"\Unknown", true, 0)], "Present",
                Limited: true, Failures: 1),
            new Folder(@"\Absent", [], "Missing"),
            new Folder(@"\Denied", [], "NotAccessible")
        ]);

        var result = await collector.CollectAsync(default);
        Observation Find(string entity, string field) =>
            result.Observations.Single(item => item.Entity == entity && item.Field == field);

        check(result.Status == RunStatus.Partial && result.ErrorCode == "ScheduledTaskInventoryLimit" &&
            Find(@"TaskScheduler:LocalMachine/\", "unreadableTaskCount").Value is 1,
            "Truncation and per-task failures are recorded independently");
        check(Find(@"task:\Fixture", "state").Value is "Disabled" &&
            Find(@"task:\Fixture", "enabled").Value is false &&
            Find(@"task:\Unknown", "state").ValueStatus == "Unresolved",
            "Task state and enabled flag are separate observations");
        check(Find(@"TaskScheduler:LocalMachine/\Absent", "observedTaskCount") is { Value: null, ValueStatus: "Missing" } &&
            Find(@"TaskScheduler:LocalMachine/\Denied", "observedTaskCount") is { Value: null, ValueStatus: "NotAccessible" } &&
            result.Observations.All(item => item.Classification == DataClassification.Restricted),
            "Missing and denied folders are distinct and task evidence is Restricted");

        var folderEvidence = await new WindowsScheduledTaskCollector(() => true, _ =>
        [
            new Folder("complete", [], "Present"),
            new Folder("partial", [new Entry("fixture-only", true, 3)], "Present", Failures: 1),
            new Folder("absent", [], "Missing"),
            new Folder("denied", [], "NotAccessible"),
            new Folder("unknown", [], "Unresolved")
        ]).CollectAsync(default);
        Observation FolderEvidence(string folder, string field) => folderEvidence.Observations.Single(item =>
            item.Entity == "TaskScheduler:LocalMachine/" + folder && item.Field == field);
        check(FolderEvidence("complete", "folderEvidenceCoverage").Value is "Complete" &&
            FolderEvidence("complete", "observedTaskCount").Value is 0 &&
            FolderEvidence("partial", "folderEvidenceCoverage").Value is "Partial" &&
            FolderEvidence("partial", "observedTaskCount").Value is 1 &&
            FolderEvidence("absent", "folderEvidenceCoverage").Value is "Missing" &&
            FolderEvidence("absent", "observedTaskCount").Value is null &&
            FolderEvidence("denied", "folderEvidenceCoverage").Value is "NotAccessible" &&
            FolderEvidence("unknown", "folderEvidenceCoverage").Value is "Unresolved",
            "A missing folder does not turn other independently sampled folders into unavailable or observed empty results");
        check(Find(@"TaskScheduler:LocalMachine/\", "folderEvidenceCoverage") is
            { Value: "Truncated", EvidenceType: "Inferred", Classification: DataClassification.Restricted },
            "A bounded folder retains explicit coverage and restricted classification");

        var resultCollector = await new WindowsScheduledTaskCollector(() => true, _ =>
        [
            new Folder("results", [
                new Entry("never", true, 3, WindowsScheduledTaskCollector.ReadLastResult(() => "267011")),
                new Entry("zero", true, 3, WindowsScheduledTaskCollector.ReadLastResult(() => 0)),
                new Entry("denied", true, 3, WindowsScheduledTaskCollector.ReadLastResult(() =>
                    throw new COMException("private fixture", unchecked((int)0x80070005)))),
                new Entry("invalid", true, 3, WindowsScheduledTaskCollector.ReadLastResult(() => "private text"))
            ], "Present")
        ]).CollectAsync(default);
        Observation LastField(string entity, string field) => resultCollector.Observations.Single(item =>
            item.Entity == $"task:{entity}" && item.Field == field);

        check(LastField("never", "lastTaskResultCode") is { Value: 267011u, ValueStatus: "Present" } &&
            LastField("never", "lastTaskResultKind") is { Value: "TaskHasNotRun", EvidenceType: "Inferred" } &&
            LastField("zero", "lastTaskResultKind").Value is "ReportedCode" &&
            LastField("zero", "lastTaskResultCode").Value is 0u,
            "The scheduler never-run sentinel and an opaque reported zero result remain distinct");
        check(LastField("denied", "lastTaskResultCode") is { Value: null, ValueStatus: "NotAccessible" } &&
            LastField("invalid", "lastTaskResultCode") is { Value: null, ValueStatus: "Unresolved" } &&
            Find(@"task:\Fixture", "lastTaskResultCode") is { Value: null, ValueStatus: "NotCollected" } &&
            WindowsScheduledTaskCollector.ReadLastResult(() => unchecked((int)0x80070005)).Code == 0x80070005u,
            "Denied, malformed, missing and signed result values are preserved without copying messages");

        var unsupported = new WindowsScheduledTaskCollector(() => false, _ => throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "20") is WindowsScheduledTaskCollector,
            "Module 20 is independently registered and platform-guarded");
    }
    private static void CheckApprovedTaskScheduleAndExecution(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), task = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 9, 20, 0, 0, TimeSpan.FromHours(3.5));
        var schedule = new SuppliedTaskSchedule(scope, task, now.AddMinutes(-2), false, TaskObservationCoverage.Complete,
            [TaskTriggerCategory.Logon, TaskTriggerCategory.Calendar], now.AddHours(1));
        var execution = new SuppliedTaskExecution(scope, task, now, TaskObservationCoverage.Complete,
            now.AddHours(-2), RecordedTaskOutcome.Failed);
        Collection Project(SuppliedTaskSchedule? scheduled, SuppliedTaskExecution? observed) =>
            ApprovedTaskExecutionEvidence.Project(scope, task, now, scheduled, observed);
        Observation Get(Collection report, string field) => report.Observations.Single(row => row.Field == field);

        var valid = Project(schedule, execution);
        check(valid.Status == RunStatus.Success &&
            Get(valid, "configuredEnabled") is { Value: false, EvidenceType: "Configured" } &&
            Get(valid, "observedTriggerCount").Value is 2 &&
            Get(valid, "triggerCategory1").Value is "Logon" &&
            Get(valid, "nextScheduledUtc").Value is string next && next.EndsWith("+00:00", StringComparison.Ordinal) &&
            Get(valid, "lastRunUtc").Value is string last && last != next &&
            Get(valid, "lastResult") is { Value: "Failed", EvidenceType: "Observed" } &&
            Get(valid, "lastResult").Source != Get(valid, "configuredEnabled").Source,
            "Approved scheduled declarations and recorded run results retain UTC and distinct sources; disabled does not erase history.");
        var denied = Project(schedule with { TriggerCoverage = TaskObservationCoverage.AccessDenied, Triggers = [] }, execution);
        var foreign = Project(schedule, execution with { Task = Guid.NewGuid() });
        var empty = Project(schedule with { Triggers = [] }, null);
        check(Get(denied, "triggerCoverage").Value is "AccessDenied" && Get(denied, "observedTriggerCount").Value is null &&
            Get(denied, "lastResult").Value is "Failed" &&
            Get(foreign, "historyCoverage").Value is "ScopeMismatch" && Get(foreign, "lastRunUtc").Value is null &&
            Get(empty, "observedTriggerCount").Value is 0 && Get(empty, "historyCoverage").Value is "NotCollected",
            "Denied, foreign and empty task sources do not fabricate timestamps or erase unrelated evidence.");
        var malformed = Project(schedule with { NextScheduledAt = now.AddHours(-1) },
            execution with { LastRunAt = now.AddTicks(1) });
        var tooMany = Project(schedule with { Triggers = new TaskTriggerCategory[33] }, execution);
        check(malformed.Status == RunStatus.Partial &&
            Get(malformed, "nextScheduledUtc") is { Value: null, ValueStatus: "InvalidEvidence" } &&
            Get(malformed, "lastRunUtc") is { Value: null, ValueStatus: "InvalidEvidence" } &&
            Get(malformed, "lastResult").Value is null && Get(tooMany, "triggerCoverage").Value is "LimitExceeded",
            "Unordered, future and oversize inputs do not become plausible task results.");
        var directory = Directory.CreateTempSubdirectory("emi-approved-task-execution-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, valid.Status,
                [new(Guid.NewGuid(), new("20", "Scheduled tasks"), now, now, 0, valid)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("nextScheduledUtc", StringComparison.Ordinal) && html.Contains("No task was opened or executed", StringComparison.Ordinal) &&
                new[] {scope, task}.All(identifier => !html.Contains(identifier.ToString("N"), StringComparison.Ordinal) &&
                    !json.Contains(identifier.ToString("N"), StringComparison.Ordinal)),
                "Standard reports preserve schedule semantics without task identifiers, actual commands, or execution claims.");
        }
        finally { directory.Delete(recursive: true); }
    }
    private static void CheckApprovedTaskDeclarations(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), task = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 9, 20, 0, 0, TimeSpan.FromHours(3.5));
        var input = new SuppliedTaskDeclarations(scope, task, now,
            new(TaskObservationCoverage.Complete, TaskDeclaredPrincipalClass.ServiceAccount, TaskDeclaredLogonClass.ServiceAccount),
            new(TaskObservationCoverage.Complete, [TaskDeclaredActionClass.ComHandler, TaskDeclaredActionClass.Executable]),
            new(TaskObservationCoverage.Complete, false, true, TaskDeclaredOverlapPolicy.Queue, 120),
            new(TaskObservationCoverage.Complete, TaskDeclaredOwnerClass.System));
        Collection Project(SuppliedTaskDeclarations? declarations) =>
            ApprovedTaskDeclarationEvidence.Project(scope, task, now, declarations);
        Observation Get(Collection report, string field) => report.Observations.Single(row => row.Field == field);

        var valid = Project(input);
        check(valid.Status == RunStatus.Success &&
            Get(valid, "principalCategory").Value is "ServiceAccount" && Get(valid, "ownerCategory").Value is "System" &&
            Get(valid, "actionCategory1").Value is "ComHandler" && Get(valid, "actionCategory2").Value is "Executable" &&
            Get(valid, "allowDemandStart").Value is false && Get(valid, "declaredOverlapPolicy").Value is "Queue" &&
            Get(valid, "executionTimeLimit") is { Value: 120u, Unit: "seconds" } &&
            valid.Observations.All(row => row.ObservedAtUtc.Offset == TimeSpan.Zero),
            "Approved task observations separately report principal, ownership, ordered action type and settings.");
        var limited = Project(input with { Owner = new(TaskObservationCoverage.AccessDenied, null),
            Actions = new(TaskObservationCoverage.Partial, []), Settings = null });
        check(limited.Status == RunStatus.Partial &&
            Get(limited, "ownerCoverage").Value is "AccessDenied" && Get(limited, "ownerCategory").Value is null &&
            Get(limited, "settingsCoverage").Value is "NotCollected" && Get(limited, "observedActionCount").Value is 0 &&
            Get(limited, "actionCoverage").Value is "Partial" && Get(limited, "principalCategory").Value is "ServiceAccount",
            "Denied and missing declarations stay distinct from a limited action count.");
        var rejected = Project(input with { Actions = new(TaskObservationCoverage.Complete, new TaskDeclaredActionClass[17]),
            Settings = new(TaskObservationCoverage.Complete, false, null, (TaskDeclaredOverlapPolicy)99, 120) });
        var deniedWithPayload = Project(input with { Owner = new(TaskObservationCoverage.AccessDenied, TaskDeclaredOwnerClass.Operator) });
        check(Get(rejected, "actionCoverage").Value is "LimitExceeded" &&
            Get(rejected, "settingsCoverage").Value is "InvalidEvidence" && Get(rejected, "allowDemandStart").Value is null &&
            Get(deniedWithPayload, "ownerCategory").Value is null &&
            Project(input with { Scope = Guid.NewGuid() }) is { ErrorCode: "TaskDeclarationScopeNotApproved", Observations.Count: 0 },
            "Oversize, unsupported, denied-with-payload and foreign declarations cannot leak details.");
        var directory = Directory.CreateTempSubdirectory("emi-approved-task-declaration-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, valid.Status,
                [new(Guid.NewGuid(), new("20", "Scheduled tasks"), now, now, 0, valid)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("ownerCategory", StringComparison.Ordinal) &&
                html.Contains("No account identifiers", StringComparison.Ordinal) &&
                new[] {scope, task}.All(identifier => !html.Contains(identifier.ToString("N"), StringComparison.Ordinal) &&
                    !json.Contains(identifier.ToString("N"), StringComparison.Ordinal)),
                "Standard reports do not export account or task identifiers, command text, or action payload.");
        }
        finally { directory.Delete(recursive: true); }
    }
}
