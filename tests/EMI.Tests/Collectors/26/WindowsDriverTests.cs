using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;
using Entry = EMI.Infrastructure.Windows.Collectors.WindowsServiceCollector.ServiceEntry;
using Snapshot = EMI.Infrastructure.Windows.Collectors.WindowsServiceCollector.ServiceSnapshot;

internal static class WindowsDriverTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        var clock = new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero);
        var collector = new WindowsDriverCollector(() => true, _ => new Snapshot(
            [new Entry("KernelFixture", "Kernel", 4, 0, ServiceType: 1),
             new Entry("FileSystemFixture", "File System", 1, 0, ServiceType: 2),
             new Entry("UnknownFixture", "Unknown", 99, 0, ServiceType: 71)], clock, true));
        var result = await collector.CollectAsync(default);
        Observation Find(string entity, string field) =>
            result.Observations.Single(item => item.Entity == entity && item.Field == field);

        check(result.Status == RunStatus.Partial && result.ErrorCode == "DriverEnumerationLimit" &&
            Find("localDrivers", "observedDriverCount").Value is 3, "Truncated driver snapshots report observed coverage");
        check(Find("driver:KernelFixture", "state").Value is "Running" &&
            Find("driver:KernelFixture", "type").Value is "Kernel" &&
            Find("driver:FileSystemFixture", "type").Value is "FileSystem" &&
            Find("driver:FileSystemFixture", "state").Value is "Stopped",
            "Driver type and runtime state remain separate");
        check(Find("driver:UnknownFixture", "typeCode").Value is 71u &&
            Find("driver:UnknownFixture", "state").ValueStatus == "Unresolved" &&
            result.Observations.All(item => item.Field != "processId"),
            "Unknown codes are retained and drivers are not assigned process IDs");

        var unsupported = new WindowsDriverCollector(() => false, _ => throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "26") is WindowsDriverCollector,
            "Module 26 is independently registered and platform-guarded");
    }
}
