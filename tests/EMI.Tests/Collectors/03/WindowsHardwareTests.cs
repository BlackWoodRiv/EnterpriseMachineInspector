using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;

internal static class WindowsHardwareTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        var collector = new WindowsHardwareCollector(() => true, () => (4096UL, 0UL), (path, name) => name switch
        {
            "SystemManufacturer" => "Test Manufacturer",
            "SystemProductName" => "Fixture Model",
            "ProcessorNameString" when path.EndsWith(@"CentralProcessor\0") => "  Fixture CPU  ",
            "VendorIdentifier" when path.EndsWith(@"CentralProcessor\0") => "FixtureVendor",
            "BIOSReleaseDate" => "12/08/2026",
            "BIOSVersion" => 15,
            "BIOSVendor" => throw new UnauthorizedAccessException(),
            _ => null
        }, () => 6UL, () => (128u, (ushort)2), () => 65_536);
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

        check(Find("cpu:0", "modelName") is { Value: "  Fixture CPU  " } model &&
            model.Source.EndsWith(@"CentralProcessor\0\ProcessorNameString", StringComparison.Ordinal) &&
            Find("cpu:0", "vendorIdentifier").Value is "FixtureVendor",
            "Processor 0 labels retain their location and exact registry text");

        check(Find("memory", "installedPhysical") is { Value: 6144UL, Unit: "bytes", Source: "GetPhysicallyInstalledSystemMemory" } &&
            Find("memory", "usablePhysical").Value is 4096UL,
            "Installed RAM converts to bytes and remains distinct from OS-usable RAM");

        check(Find("cpu", "systemActiveLogicalProcessors") is
                { Value: 128u, Unit: "count", Source: "GetActiveProcessorCount(ALL_PROCESSOR_GROUPS)", ValueStatus: "Present" } &&
            Find("cpu", "systemActiveProcessorGroups") is
                { Value: (ushort)2, Source: "GetActiveProcessorGroupCount", ValueStatus: "Present" } &&
            Find("cpu", "processVisibleLogicalProcessors").Value is int visible && visible == Environment.ProcessorCount,
            "System-wide processor evidence includes all groups and preserves the process-visible count separately");

        check(Find("memory", "systemPageSize") is
                { Value: 65_536, Unit: "bytes", Source: "Environment.SystemPageSize",
                    ValueStatus: "Present", EvidenceType: "Observed" } &&
            !result.Observations.Any(item => item.Field.Contains("granularity", StringComparison.OrdinalIgnoreCase)),
            "OS page size uses the positive observed bytes and does not infer allocation granularity");

        var noMemory = new WindowsHardwareCollector(() => true, () => null, (_, _) => "fixture", () => null,
            () => (0u, (ushort)1), () => 0);
        var missingMemory = await noMemory.CollectAsync(default);
        check(missingMemory.Observations.Single(item => item.Field == "usablePhysical") is
            { Value: null, ValueStatus: "NotAccessible" } &&
            missingMemory.Observations.Any(item => item.Entity == "bios" && item.Value is "fixture") &&
            missingMemory.Observations.Single(item => item.Field == "installedPhysical") is
                { Value: null, ValueStatus: "NotAccessible" },
            "Missing physical memory data does not discard firmware observations");
        check(missingMemory.Observations.Single(item => item.Field == "systemActiveLogicalProcessors") is
            { Value: null, ValueStatus: "Unresolved" } &&
            missingMemory.Observations.Single(item => item.Field == "systemActiveProcessorGroups") is
                { Value: (ushort)1, ValueStatus: "Present" },
            "A failed active processor count does not discard the independently observed group count");

        var negativePage = new WindowsHardwareCollector(() => true, () => (4096UL, 1024UL), (_, _) => null,
            () => null, () => (1u, (ushort)1), () => -1);
        var negativePageResult = await negativePage.CollectAsync(default);
        check(new[] { missingMemory, negativePageResult }.All(collection => collection.Status == RunStatus.Partial &&
                collection.Observations.Single(item => item.Field == "systemPageSize") is
                    { Value: null, Unit: "bytes", ValueStatus: "Unresolved" }),
            "Zero and negative page sizes stay unresolved without discarding other partial evidence");

        var unsupported = new WindowsHardwareCollector(() => false, () => throw new InvalidOperationException(),
            (_, _) => throw new InvalidOperationException(), () => throw new InvalidOperationException(),
            () => throw new InvalidOperationException(), () => throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "03") is WindowsHardwareCollector,
            "Module 03 registers an independent platform-guarded collector");
    }
}
