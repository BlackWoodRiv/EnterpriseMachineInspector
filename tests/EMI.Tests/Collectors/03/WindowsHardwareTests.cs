using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;

internal static class WindowsHardwareTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        var collector = new WindowsHardwareCollector(() => true, () => (4096UL, 0UL), name => name switch
        {
            "SystemManufacturer" => "Test Manufacturer",
            "SystemProductName" => "Fixture Model",
            "BIOSReleaseDate" => "12/08/2026",
            "BIOSVersion" => 15,
            "BIOSVendor" => throw new UnauthorizedAccessException(),
            _ => null
        });
        var result = await collector.CollectAsync(default);
        Observation Find(string entity, string field) =>
            result.Observations.Single(item => item.Entity == entity && item.Field == field);

        check(result.Status == RunStatus.Partial &&
            Find("memory", "availablePhysical") is { Value: 0UL, Unit: "bytes", ValueStatus: "Present" },
            "Zero available RAM stays distinct from a failed read");
        check(Find("system", "manufacturer") is { Value: "Test Manufacturer", EvidenceType: "Configured" } source &&
            source.Source.EndsWith(@"\SystemManufacturer", StringComparison.Ordinal) &&
            Find("system", "productName").Value is "Fixture Model", "System identity preserves provenance");
        check(Find("bios", "releaseDateLabel") is { Value: "12/08/2026" } &&
            Find("bios", "version") is { Value: null, ValueStatus: "Unresolved" } &&
            Find("bios", "vendor") is { Value: null, ValueStatus: "NotAccessible" } &&
            Find("board", "manufacturer") is { Value: null, ValueStatus: "Missing" },
            "Firmware labels and distinct failure statuses are retained");

        var noMemory = new WindowsHardwareCollector(() => true, () => null, _ => "fixture");
        var missingMemory = await noMemory.CollectAsync(default);
        check(missingMemory.Observations.Single(item => item.Field == "usablePhysical") is
            { Value: null, ValueStatus: "NotAccessible" } &&
            missingMemory.Observations.Any(item => item.Entity == "bios" && item.Value is "fixture"),
            "Missing physical memory data does not discard firmware observations");

        var unsupported = new WindowsHardwareCollector(() => false, () => throw new InvalidOperationException(),
            _ => throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "03") is WindowsHardwareCollector,
            "Module 03 registers an independent platform-guarded collector");
    }
}
