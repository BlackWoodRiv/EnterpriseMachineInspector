using System.Runtime.InteropServices;
using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;
using Folder = EMI.Infrastructure.Windows.Collectors.WindowsScheduledTaskCollector.FolderSnapshot;
using Entry = EMI.Infrastructure.Windows.Collectors.WindowsScheduledTaskCollector.TaskEntry;

internal static class WindowsScheduledTaskTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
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
}
