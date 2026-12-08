using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;
using Entry = EMI.Infrastructure.Windows.Collectors.WindowsServiceCollector.ServiceEntry;
using Snapshot = EMI.Infrastructure.Windows.Collectors.WindowsServiceCollector.ServiceSnapshot;

internal static class WindowsServiceTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        var time = new DateTimeOffset(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);
        var collector = new WindowsServiceCollector(() => true, _ => new Snapshot(
        [
            new Entry("running", "Running Fixture", 4, 321),
            new Entry("stopped", "Stopped Fixture", 1, 123),
            new Entry("pending", "Pending Fixture", 2, 654),
            new Entry("future", "Unknown Fixture", 99, 0)
        ], time, true));
        var result = await collector.CollectAsync(default);
        Observation Find(string name, string field) =>
            result.Observations.Single(item => item.Entity == name && item.Field == field);

        check(result.Status == RunStatus.Partial && result.ErrorCode == "ServiceEnumerationLimit" &&
            result.Observations.All(item => item.ObservedAtUtc == time),
            "Truncated SCM data remains usable and shares its snapshot timestamp");
        check(Find("running", "processId") is { Value: 321u, ValueStatus: "Present" } &&
            Find("running", "state").Value is "Running", "Running services retain a valid PID");
        check(Find("pending", "processId") is { Value: null, ValueStatus: "Unresolved" } &&
            Find("stopped", "processId") is { Value: null, ValueStatus: "NotApplicable" },
            "Transition and stopped states do not expose stale PIDs");
        check(Find("future", "stateCode").Value is 99u &&
            Find("future", "state") is { Value: null, ValueStatus: "Unresolved" },
            "Unknown SCM state codes remain observable");

        var unsupported = new WindowsServiceCollector(() => false, _ => throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "09") is WindowsServiceCollector,
            "The Windows service collector is independently registered and platform-guarded");
    }
}
