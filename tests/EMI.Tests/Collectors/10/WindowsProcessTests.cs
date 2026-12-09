using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;
using Entry = EMI.Infrastructure.Windows.Collectors.WindowsProcessCollector.ProcessEntry;
using Snapshot = EMI.Infrastructure.Windows.Collectors.WindowsProcessCollector.ProcessSnapshot;

internal static class WindowsProcessTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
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

        var unsupported = new WindowsProcessCollector(() => false, _ => throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "10") is WindowsProcessCollector,
            "The process snapshot collector is independently registered and platform-guarded");
    }
}
