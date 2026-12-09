using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;

internal static class WindowsTimeTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        const string peers = "clock.example.invalid,0x9 secondary.example.invalid,0x8";
        var collector = new WindowsTimeCollector(new FixtureClock(), (path, name) => (path, name) switch
        {
            (WindowsTimeCollector.LocalPath + @"\Parameters", "Type") => "NT5DS",
            (WindowsTimeCollector.LocalPath + @"\Parameters", "NtpServer") => peers,
            (WindowsTimeCollector.LocalPath + @"\TimeProviders\NtpClient", "Enabled") => 0,
            (WindowsTimeCollector.PolicyPath, "Type") => "NTP",
            (WindowsTimeCollector.PolicyPath, "SpecialPollInterval") => 900,
            (WindowsTimeCollector.PolicyPath, "NtpServer") => throw new UnauthorizedAccessException("fixture"),
            (_, "SpecialPollInterval") => "unexpected registry type",
            _ => null
        }, () => true);

        var result = await collector.CollectAsync(default);
        Observation Find(string entity, string field) =>
            result.Observations.Single(item => item.Entity == entity && item.Field == field);

        check(result.Status == RunStatus.Partial, "Configured time data does not establish synchronization");
        check(Find("clock", "localTime").Value is DateTimeOffset local && local.Hour == 8 &&
            local.Offset == TimeSpan.FromHours(-4), "Local time retains its offset");
        check(Find("clock", "utcTime").Value is DateTimeOffset utc && utc.Hour == 12 &&
            utc.Offset == TimeSpan.Zero && Find("clock", "utcOffset").Value is -14400L,
            "UTC and signed offset match the local observation");
        check(Find("windowsTime.local", "configuredPeers").Value as string == peers,
            "Configured peer list preserves the registry value");
        check(Find("windowsTime.local", "syncMode").Value as string == "NT5DS" &&
            Find("windowsTime.policy", "syncMode") is { Value: "NTP", EvidenceType: "Configured" },
            "Local and policy modes are reported separately");
        check(Find("windowsTime.local", "ntpClientEnabled") is { Value: 0u, ValueStatus: "Present" },
            "Disabled NTP client is distinct from a missing setting");
        check(Find("windowsTime.policy", "specialPollInterval") is { Value: 900u, Unit: "seconds" } poll &&
            poll.Source.Contains(WindowsTimeCollector.PolicyPath, StringComparison.Ordinal),
            "Policy poll interval preserves its unit and registry source");
        check(Find("windowsTime.policy", "configuredPeers") is { Value: null, ValueStatus: "NotAccessible" } &&
            Find("windowsTime.local", "specialPollInterval") is { Value: null, ValueStatus: "Unresolved" },
            "Registry denial and an unexpected value type remain distinct");

        var empty = new WindowsTimeCollector(new FixtureClock(), (_, _) => null, () => true);
        var emptyResult = await empty.CollectAsync(default);
        check(emptyResult.Observations.Where(item => item.EvidenceType == "Configured").All(
            item => item is { Value: null, ValueStatus: "Missing" }),
            "Unset settings are reported as missing");
        check(WindowsInventory.CreateCollectors().Single(item => item.Descriptor.Id == "38") is WindowsTimeCollector,
            "The Windows registry uses the independent time collector");

        var nonHour = TimeZoneInfo.CreateCustomTimeZone("Fixture+05:45", TimeSpan.FromMinutes(345), "Fixture", "Fixture");
        var coherent = await new WindowsTimeCollector(new FixtureClock(nonHour), (_, _) => null, () => true)
            .CollectAsync(default);
        var coherentClock = coherent.Observations.Where(item => item.Entity == "clock").ToArray();
        check(coherentClock.Select(item => item.ObservedAtUtc).Distinct().Count() == 1 &&
            coherentClock.Single(item => item.Field == "utcOffset").Value is 20700L &&
            coherentClock.Single(item => item.Field == "localTime").Value is DateTimeOffset positiveLocal &&
            positiveLocal.ToUniversalTime() == coherentClock.Single(item => item.Field == "utcTime").ObservedAtUtc,
            "Fractional-hour offset and local time share one UTC instant");

        var edge = await new WindowsTimeCollector(new FixtureClock(nonHour, DateTimeOffset.MaxValue),
            (_, _) => null, () => true).CollectAsync(default);
        check(edge.Observations.Single(item => item.Field == "localTime") is { Value: null, ValueStatus: "Unresolved" } &&
            edge.Observations.Single(item => item.Field == "utcOffset") is { Value: null, ValueStatus: "Unresolved" } &&
            edge.Observations.Single(item => item.Field == "timeZone").ValueStatus == "Present",
            "A clamped date retains the zone but does not publish an invalid local instant or offset");

        var unavailableZone = await new WindowsTimeCollector(new FixtureClock(denyZone: true), (_, _) => null,
            () => true).CollectAsync(default);
        check(unavailableZone.Observations.Single(item => item.Field == "timeZone").ValueStatus == "NotAccessible" &&
            unavailableZone.Observations.Single(item => item.Field == "utcOffset").Value is null &&
            unavailableZone.Observations.Single(item => item.Field == "utcTime").Value is DateTimeOffset &&
            unavailableZone.Observations.Count(item => item.EvidenceType == "Configured") == 7,
            "Time zone access failure preserves UTC and independent registry observations");

        var unsupported = new WindowsTimeCollector(new FixtureClock(), (_, _) =>
            throw new InvalidOperationException("Unsupported collectors must not read settings."), () => false);
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported,
            "Unsupported platform does not read settings");

        using var cancellation = new CancellationTokenSource();
        int reads = 0;
        var cancellable = new WindowsTimeCollector(new FixtureClock(), (_, _) =>
        {
            reads++;
            cancellation.Cancel();
            return null;
        }, () => true);
        try
        {
            await cancellable.CollectAsync(cancellation.Token);
            check(false, "Collector should honor cancellation between settings");
        }
        catch (OperationCanceledException)
        {
            check(reads == 1, "Cancellation prevents further registry reads");
        }
    }

    private sealed class FixtureClock(TimeZoneInfo? zone = null, DateTimeOffset? instant = null, bool denyZone = false)
        : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => instant ?? new(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);

        public override TimeZoneInfo LocalTimeZone => denyZone
            ? throw new System.Security.SecurityException("fixture")
            : zone ?? TimeZoneInfo.CreateCustomTimeZone("Fixture", TimeSpan.FromHours(-4), "Fixture", "Fixture");
    }
}
