using EMI.Application;
using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;
using Context = EMI.Infrastructure.Windows.Collectors.WindowsExecutionContextCollector.ContextSnapshot;

internal static class WindowsContextTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        var time = new DateTimeOffset(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);

        async Task<Dictionary<string, Observation>> Read(Context fixture)
        {
            var result = await new WindowsExecutionContextCollector(() => fixture).CollectAsync(default);
            check(result.Status == RunStatus.Partial && result.Observations.All(item => item.ObservedAtUtc == time),
                "Token observations retain their snapshot time and partial capability coverage");
            return result.Observations.ToDictionary(item => item.Field);
        }

        var limited = await Read(new Context(10, false, false, 3, 0x2000, time));
        check(limited["elevationType"].Value is "Limited" && limited["integrityLevel"].Value is "Medium" &&
            limited["effectiveAdministrator"].Value is false && limited["isElevated"].Value is false,
            "A filtered medium token is distinguished from an elevated administrator");

        var full = await Read(new Context(11, true, true, 2, 0x3000, time));
        check(full["elevationType"].Value is "Full" && full["integrityLevel"].Value is "High" &&
            full["isElevated"].Value is true, "Full and high token metadata remain distinct from role membership");

        var unknown = await Read(new Context(12, false, null, 99, 0x1234, time));
        check(unknown["elevationTypeCode"].Value is 99 && unknown["elevationType"].ValueStatus == "Unresolved" &&
            unknown["integrityRid"].Value is 0x1234u && unknown["integrityLevel"].ValueStatus == "Unresolved" &&
            unknown["isElevated"] is { Value: null, ValueStatus: "NotAccessible" },
            "Unknown raw values are retained and failed reads are not reported as false");

        bool continued = false;
        var probes = new WindowsExecutionContextCollector(() => new Context(13, false, false, 1, 0x2000, time),
        [
            new("denied", "fixture registry", () => throw new UnauthorizedAccessException("fixture detail")),
            new("missing", "fixture store", () => false),
            new("unresolved", "fixture SCM", () => throw new IOException("fixture detail")),
            new("available", "fixture", () => continued = true)
        ]);
        var capabilities = (await probes.CollectAsync(default)).Observations.Where(item => item.Entity == "capability")
            .ToDictionary(item => item.Field);
        check(capabilities["denied"] is { Value: "AccessDenied", Source: "fixture registry" } &&
            capabilities["missing"].Value is "Missing" && capabilities["unresolved"].Value is "Unresolved",
            "Local access probes distinguish denied, missing and unresolved resources");
        check(continued && capabilities["available"].Value is "Available",
            "A failed probe does not prevent subsequent independent probes");

        var summaryCollector = new WindowsExecutionContextCollector(() => new Context(15, false, false, 1, 0x2000, time), [
            new("registryRead", "private fixture source", () => throw new UnauthorizedAccessException("private message")),
            new("serviceEnumeration", "fixture SCM", () => throw new PlatformNotSupportedException()),
            new("machineRootStoreRead", "fixture store", () => true)
        ]);
        var observed = await summaryCollector.CollectAsync(default);
        var summary = ExecutionCapabilitySummary.Create(true, observed);
        check(summary.PlatformSupported && summary.ScopedFileMetadataRequiresConsent &&
            summary.LocalCapabilities.Select(capability => capability.State).SequenceEqual(
                [LocalCapabilityState.AccessDenied, LocalCapabilityState.PlatformUnavailable, LocalCapabilityState.Available]),
            "Typed permission summary distinguishes denial, platform resource limitations and scoped consent");
        string encoded = System.Text.Json.JsonSerializer.Serialize(summary);
        check(!encoded.Contains("private", StringComparison.Ordinal) &&
            summary.LocalCapabilities.All(capability => capability.Capability.Length <= 32),
            "Readiness output is scoped and contains no raw source, exception, token or account data");
        var nonWindows = ExecutionCapabilitySummary.Create(false, observed);
        check(!nonWindows.PlatformSupported && nonWindows.ScopedFileMetadataRequiresConsent &&
            nonWindows.LocalCapabilities.All(capability => capability.State == LocalCapabilityState.PlatformUnavailable),
            "An unavailable platform cannot accidentally surface another machine's probe states as available");
        var ambiguous = ExecutionCapabilitySummary.Create(true, observed with {
            Observations = observed.Observations.Concat(
                observed.Observations.Where(item => item.Field == "registryRead")).ToArray()
        });
        check(ambiguous.LocalCapabilities[0].State == LocalCapabilityState.Unknown &&
            ambiguous.LocalCapabilities[1].State == LocalCapabilityState.PlatformUnavailable &&
            ExecutionCapabilitySummary.Create(true).LocalCapabilities.All(item => item.State == LocalCapabilityState.Unknown),
            "Duplicate or missing evidence cannot invent availability or permission denial");

        var unsupported = new WindowsExecutionContextCollector(() => null);
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "01") is WindowsExecutionContextCollector,
            "Module 01 is registered independently and platform-guarded");
    }
}
