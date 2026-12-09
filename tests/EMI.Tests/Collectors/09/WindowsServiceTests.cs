using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;
using Configuration = EMI.Infrastructure.Windows.Collectors.WindowsServiceCollector.StartConfiguration;
using Entry = EMI.Infrastructure.Windows.Collectors.WindowsServiceCollector.ServiceEntry;
using Snapshot = EMI.Infrastructure.Windows.Collectors.WindowsServiceCollector.ServiceSnapshot;

internal static class WindowsServiceTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        var time = new DateTimeOffset(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);
        var collector = new WindowsServiceCollector(() => true, _ => new Snapshot(
        [
            new Entry("running", "Running Fixture", 4, 321, new Configuration(2, "Present", time, true, "Present")),
            new Entry("stopped", "Stopped Fixture", 1, 123, new Configuration(null, "NotAccessible", time)),
            new Entry("plain-auto", "Plain Automatic Fixture", 1, 0, new Configuration(2, "Present", time, false, "Present")),
            new Entry("manual", "Manual Fixture", 1, 0, new Configuration(3, "Present", time)),
            new Entry("pending", "Pending Fixture", 2, 654),
            new Entry("future", "Unknown Fixture", 99, 0, new Configuration(91, "Present", time))
        ], time, true, ConfigLimited: true));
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

        check(Find("running", "startMode") is { Value: "Automatic", EvidenceType: "Configured" } &&
            Find("running", "state") is { Value: "Running", EvidenceType: "Observed" },
            "Configured startup and observed runtime state have distinct provenance");
        check(Find("stopped", "startMode").ValueStatus == "NotAccessible" &&
            Find("pending", "startMode").ValueStatus == "NotCollected" &&
            Find("future", "startMode") is { Value: null, ValueStatus: "Unresolved" } &&
            Find("future", "startModeCode").Value is 91u,
            "Denied, unqueried and unknown start types remain distinct");
        check(Find("scm", "configurationLimitReached").Value is true,
            "The configuration budget is visible even when enumeration is also truncated");

        check(Find("running", "delayedAutomaticStart") is { Value: true, EvidenceType: "Configured" } &&
            Find("plain-auto", "delayedAutomaticStart") is { Value: false, ValueStatus: "Present" } &&
            Find("manual", "delayedAutomaticStart") is { Value: null, ValueStatus: "NotApplicable" } &&
            Find("stopped", "delayedAutomaticStart").ValueStatus == "NotAccessible",
            "Delayed start distinguishes true, false, inapplicable and unreadable settings");

        var unsupported = new WindowsServiceCollector(() => false, _ => throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "09") is WindowsServiceCollector,
            "The Windows service collector is independently registered and platform-guarded");
    }
}
