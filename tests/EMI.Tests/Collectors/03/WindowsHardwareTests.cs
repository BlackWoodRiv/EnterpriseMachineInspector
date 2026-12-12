using EMI.Application;
using EMI.Reporting;
using EMI.Application.Analysis;
using System.Buffers.Binary;
using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;

internal static class WindowsHardwareTests
{
    private static async Task CheckNativePowerStatusAsync(Action<bool, string> check)
    {
        var now = DateTimeOffset.UtcNow;
        Observation Field(IReadOnlyList<Observation> rows, string field) =>
            rows.Single(row => row.Field == field);

        var charging = WindowsSystemPowerStatus.Project(true, 0, 1, 8, 63, now);
        check(Field(charging, "acLineStatus").Value is "Online" &&
            Field(charging, "batteryPresent").Value is true &&
            Field(charging, "batteryCharging").Value is true &&
            Field(charging, "batteryChargePercent") is { Value: 63, Unit: "percent", ValueStatus: "Present" },
            "Power status preserves independent AC, charging and aggregate charge evidence");

        var empty = WindowsSystemPowerStatus.Project(true, 0, 0, 4, 0, now);
        check(Field(empty, "batteryChargePercent") is { Value: 0, ValueStatus: "Present" } &&
            Field(empty, "batteryCharging").Value is false, "A known zero charge remains present");

        var absent = WindowsSystemPowerStatus.Project(true, 0, 1, 128, 255, now);
        check(Field(absent, "batteryPresent") is { Value: false, ValueStatus: "Present" } &&
            Field(absent, "batteryChargePercent") is { Value: null, ValueStatus: "NotSupported" },
            "No battery is distinct from an unknown battery");

        var unknown = WindowsSystemPowerStatus.Project(true, 0, 255, 255, 255, now);
        check(unknown.All(row => row.Value is null && row.ValueStatus == "Unresolved"),
            "Native unknown sentinels do not become false or zero");

        var invalid = WindowsSystemPowerStatus.Project(true, 0, 1, 136, 101, now);
        check(Field(invalid, "acLineStatus").Value is "Online" &&
            Field(invalid, "batteryPresent") is { Value: null, ValueStatus: "Unresolved" },
            "Contradictory flags cannot hide independent AC evidence");

        var badPercent = WindowsSystemPowerStatus.Project(true, 0, 0, 0, 101, now);
        check(Field(badPercent, "batteryPresent").Value is true &&
            Field(badPercent, "batteryChargePercent") is { Value: null, ValueStatus: "Unresolved" },
            "Out-of-range charge does not invalidate battery presence");

        check(WindowsSystemPowerStatus.Project(false, 5, 1, 8, 63, now)
            .All(row => row.Value is null && row.ValueStatus == "NotAccessible") &&
            WindowsSystemPowerStatus.Project(false, 31, 1, 8, 63, now)
            .All(row => row.Value is null && row.ValueStatus == "Unresolved"),
            "Failed calls ignore native output and distinguish access denial");

        var integrated = await new WindowsHardwareCollector(() => true, () => (4096UL, 1024UL),
            (_, _) => null, () => 4UL, () => (1u, (ushort)1), () => 4096, () => 65_536u,
            readPowerStatus: _ => charging).CollectAsync(default);
        check(integrated.Observations.Any(row => row.Entity == "power:system" &&
            row.Field == "batteryChargePercent" && Equals(row.Value, 63)) &&
            integrated.Observations.Any(row => row.Entity == "memory" && row.Field == "usablePhysical"),
            "Hardware collector adds power evidence without replacing memory evidence");
    }

    private static async Task CheckNativeDiskInventoryAsync(Action<bool, string> check)
    {
        var now = DateTimeOffset.UtcNow;
        using var cancel = new CancellationTokenSource();
        var rows = WindowsDiskInventory.Project(
            new("Observed", [new(17, 1000, 4, 0), new(15, 2000, null, 1), new(0, null)]),
            new("Observed", [new(1, 1000), new(16, 2000)]), now, now, default);
        Observation Find(string entity, string field) =>
            rows.Single(row => row.Entity == entity && row.Field == field);
        check(Find("hardware:physicalDisk:1", "diskKind").Value is "PhysicalProviderReported" &&
            Find("hardware:physicalDisk:1", "mediaType").Value is "SSD" &&
            Find("hardware:physicalDisk:1", "reportedHealth").Value is "Healthy",
            "Physical-provider metadata distinguishes observed media and healthy code zero");
        check(Find("hardware:physicalDisk:2", "diskKind").Value is "VirtualReported" &&
            Find("hardware:diskDevice:2", "diskKind").Value is "VirtualReported" &&
            Find("hardware:diskDevice:1", "diskKind") is { Value: null, ValueStatus: "Unresolved" },
            "Virtual bus declarations are distinct; ordinary device bus alone does not establish physical topology");
        check(Find("hardware:physicalDisk:3", "busType").Value is null &&
            rows.Where(row => row.Field == "temperatureCelsius").All(row =>
                row.Value is null && row.ValueStatus == "NotCollected"),
            "Unknown bus and uncollected sensor values never become numeric zero");
        check(Find("hardware:physicalDisk", "physicalProviderReportedCount").Value is 1 &&
            Find("hardware:physicalDisk", "virtualReportedCount").Value is 1 &&
            Find("hardware:physicalDisk", "unclassifiedCount").Value is 1,
            "Provider counts remain scoped independently");
        var denied = WindowsDiskInventory.Project(new("AccessDenied", []), new("Observed", []), now, now, default);
        check(denied.Any(row => row is { Entity: "hardware:physicalDisk", Field: "observedRecordCount",
                Value: null, ValueStatus: "NotAccessible" }) &&
            denied.Any(row => row is { Entity: "hardware:diskDevice", Field: "observedRecordCount", Value: 0 }),
            "Access denial is not a successful empty inventory");
        var limit = WindowsDiskInventory.Project(new("Observed",
            Enumerable.Repeat(new WindowsDiskInventory.Disk(17, 1), WindowsCpuDimmInventory.MaximumRows + 1).ToArray()),
            new("Unavailable", []), now, now, default);
        check(limit.Any(row => row is { Entity: "hardware:physicalDisk", Field: "inventoryCoverage", Value: "Partial" }) &&
            limit.Count(row => row.Entity.StartsWith("hardware:physicalDisk:", StringComparison.Ordinal) &&
                row.Field == "diskKind") == WindowsCpuDimmInventory.MaximumRows,
            "Over-budget inventory is bounded and partial");
        check(WindowsDiskInventory.Code((ushort)0) == 0 && WindowsDiskInventory.Code(-1) is null &&
            WindowsDiskInventory.Code("0") is null, "Provider codes reject incompatible types");
        cancel.Cancel();
        bool cancelled = false;
        try { WindowsDiskInventory.Project(new("Observed", []), new("Observed", []), now, now, cancel.Token); }
        catch (OperationCanceledException) { cancelled = true; }
        check(cancelled, "Disk projection observes cancellation");
        var integrated = await new WindowsHardwareCollector(() => true, () => (4096UL, 1024UL),
            (_, _) => null, () => 4UL, () => (1u, (ushort)1), () => 4096, () => 65536u,
            readDisks: _ => rows).CollectAsync(default);
        check(integrated.Observations.Any(row => row.Field == "diskKind") &&
            integrated.Observations.Any(row => row.Field == "usablePhysical"),
            "Hardware collector preserves memory and disk observations together");
    }

    private static async Task CheckNativePeripheralsAsync(Action<bool, string> check)
    {
        var now = DateTimeOffset.UtcNow;
        var graphics = WindowsPeripheralInventory.Project("hardware:graphics", "fixture",
            new WindowsCpuDimmInventory.Sample<WindowsPeripheralInventory.Graphics>("Observed",
                [new("Fixture GPU", "1.2", 1024, 1920, 1080, 60), new(null, null, null, 0, 99999, 1_001)]),
            WindowsPeripheralInventory.GraphicsFields, now, default);
        Observation Find(IReadOnlyList<Observation> rows, string entity, string field) =>
            rows.Single(row => row.Entity == entity && row.Field == field);
        check(Find(graphics, "hardware:graphics:1", "providerReportedAdapterMemory32Bit") is
                { Value: 1024u, Unit: "bytes" } &&
            Find(graphics, "hardware:graphics:1", "providerModeWidth") is { Value: 1920u, Unit: "pixels" },
            "Graphics provider memory is explicitly 32-bit and mode evidence has independent units");
        check(graphics.Where(row => row.Entity == "hardware:graphics:2").All(row => row.Value is null &&
                row.ValueStatus == "Unresolved"), "Malformed and absent GPU fields remain unresolved");
        var display = WindowsPeripheralInventory.DisplayFields(new("Fixture monitor", 3840, null));
        check(display.Single(f => f.Name == "providerScreenWidth").Value is 3840u &&
            display.Single(f => f.Name == "providerScreenHeight").Value is null,
            "Display dimensions preserve independent missing fields");
        check(WindowsPeripheralInventory.Label("A\nB") is null &&
            WindowsPeripheralInventory.Label(new string('x', 257)) is null &&
            WindowsPeripheralInventory.DeviceFields(new("USB")).Single().Value is "USB",
            "Device metadata keeps class labels without identifiers and rejects malformed text");
        var battery = WindowsPeripheralInventory.BatteryFields(new(50_000, 0));
        check(battery[0] is { Value: 50_000u, Unit: "mWh" } && battery[1].Value is null,
            "Unavailable full-charge capacity is not inferred as zero");
        check(WindowsPeripheralInventory.Celsius(2732) == 0.05m &&
            WindowsPeripheralInventory.Celsius(0) is null && WindowsPeripheralInventory.Celsius(null) is null,
            "Thermal zone conversion preserves measured near-zero values and missing samples");
        var tpm = WindowsPeripheralInventory.TpmFields(new("2.0, 0, 1.59", false, null));
        check(tpm[0].Value is "2.0" && tpm[1].Value is false && tpm[2].Value is null &&
            WindowsPeripheralInventory.TpmFamily("2.1") is null,
            "TPM specification and provider initial state are independent, not readiness or attestation");
        var denied = WindowsPeripheralInventory.Project("hardware:tpm", "fixture",
            new WindowsCpuDimmInventory.Sample<WindowsPeripheralInventory.Tpm>("AccessDenied", []),
            WindowsPeripheralInventory.TpmFields, now, default);
        check(Find(denied, "hardware:tpm", "observedRecordCount") is { Value: null, ValueStatus: "NotAccessible" } &&
            graphics.All(row => row.Classification == DataClassification.Restricted),
            "Denied source is not an empty inventory and metadata stays restricted");
        var limit = WindowsPeripheralInventory.Project("hardware:device", "fixture",
            new WindowsCpuDimmInventory.Sample<WindowsPeripheralInventory.Device>("Observed",
                Enumerable.Repeat(new WindowsPeripheralInventory.Device("USB"), WindowsCpuDimmInventory.MaximumRows + 1).ToArray()),
            WindowsPeripheralInventory.DeviceFields, now, default);
        check(Find(limit, "hardware:device", "inventoryCoverage").Value is "Partial" &&
            limit.Count(row => row.Field == "pnpClass") == WindowsCpuDimmInventory.MaximumRows,
            "Oversized peripheral inventories preserve explicit bounded coverage");
        using var cancel = new CancellationTokenSource();
        cancel.Cancel();
        bool cancelled = false;
        try
        {
            WindowsPeripheralInventory.Project("hardware:device", "fixture",
                new WindowsCpuDimmInventory.Sample<WindowsPeripheralInventory.Device>("Observed", []),
                WindowsPeripheralInventory.DeviceFields, now, cancel.Token);
        }
        catch (OperationCanceledException) { cancelled = true; }
        check(cancelled, "Peripheral projection observes cancellation");
        var integrated = await new WindowsHardwareCollector(() => true, () => (4096UL, 1024UL),
            (_, _) => null, () => 4UL, () => (1u, (ushort)1), () => 4096, () => 65_536u,
            readPeripherals: _ => graphics.Concat(denied).ToArray()).CollectAsync(default);
        check(integrated.Observations.Any(row => row.Field == "adapterName") &&
            integrated.Observations.Any(row => row.Entity == "hardware:tpm" && row.ValueStatus == "NotAccessible") &&
            integrated.Observations.Any(row => row.Field == "usablePhysical"),
            "Independent peripheral denial does not erase graphics or baseline hardware observations");
    }

    internal static async Task RunAsync(Action<bool, string> check)
    {
        CheckHardwareComponents(check);
        CheckNativeCpuDimms(check);
        await CheckNativePowerStatusAsync(check);
        await CheckNativeDiskInventoryAsync(check);
        await CheckNativePeripheralsAsync(check);
        CheckSuppliedDriveEvidence(check);
        CheckSuppliedDisplayEvidence(check);
        CheckSuppliedBatteryEvidence(check);
        await CheckScopedHardwareAsync(check);
        await CheckCpuAndDimmSupplyAsync(check);
        await CheckSuppliedTpmCapabilitiesAsync(check);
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
        }, () => 6UL, () => (128u, (ushort)2), () => 4096, () => 65_536u, _ => new(2, "Present"), _ => new(12, 24, "Present", "Present"),
            _ => new("Partial", [new(2, 2, 262_144UL, 1)
            { MinLineBytes = 64, MaxLineBytes = 64, KnownTypes = 1, OmittedLineSizes = 1, OmittedTypes = 1 }], 0));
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
                { Value: 4096, Unit: "bytes", Source: "Environment.SystemPageSize",
                    ValueStatus: "Present", EvidenceType: "Observed" } &&
            Find("memory", "nativeAllocationGranularity") is
                { Value: 65_536u, Unit: "bytes", Source: "GetNativeSystemInfo.dwAllocationGranularity",
                    ValueStatus: "Present", EvidenceType: "Observed" },
            "OS page size and native allocation granularity preserve independent byte measurements");

        check(Find("cpu", "systemProcessorPackageCount") is { Value: 2, Unit: "count", ValueStatus: "Present",
                Source: "GetLogicalProcessorInformationEx.RelationProcessorPackage" },
            "Processor packages remain independent of cores, logical processors and processor groups");
        foreach (var (installed, usable, expected, difference) in new (ulong?, ulong?, string, ulong?)[]
        {
            (4, 4096, "Comparable", 0), (6, 4096, "Comparable", 2048),
            (4, 6000, "Inconsistent", null), (4, 0, "Inconsistent", null),
            (null, 4096, "InstalledUnavailable", null), (0, 4096, "InstalledUnavailable", null),
            (4, null, "UsableUnavailable", null), (null, null, "BothUnavailable", null)
        })
        {
            var memoryCase = await new WindowsHardwareCollector(() => true,
                () => usable is ulong total ? (total, 0UL) : null, (_, _) => null, () => installed, () => (1u, (ushort)1), () => 4096, () => 65_536u).CollectAsync(default);
            var outcome = memoryCase.Observations.Single(item => item.Field == "installedUsableMemoryCoverage");
            var delta = memoryCase.Observations.SingleOrDefault(item => item.Field == "installedMinusUsablePhysical");
            check(Equals(outcome.Value, expected) && Equals(delta?.Value, difference) &&
                (delta is null || delta is { Unit: "bytes", EvidenceType: "Inferred" }),
                "Physical RAM difference is published only for comparable evidence, including a known zero");
        }

        static byte[] PackageRow(int pointerSize, ushort groups)
        {
            byte[] data = new byte[32 + groups * (pointerSize + 8)];
            BinaryPrimitives.WriteUInt32LittleEndian(data, WindowsProcessorTopology.ProcessorPackageRelation);
            BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(4), (uint)data.Length);
            BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(30), groups);
            return data;
        }
        var x64Package = PackageRow(8, 2);
        check(WindowsProcessorTopology.CountPackages([.. x64Package, .. PackageRow(8, 1)], 8) is
                { Count: 2, Coverage: "Present" } &&
            WindowsProcessorTopology.CountPackages(PackageRow(4, 1), 4) is { Count: 1, Coverage: "Present" },
            "Bounded parser counts complete native package records on both pointer-width layouts");
        check(WindowsProcessorTopology.CountPackages(x64Package[..^1], 8) is { Count: null, Coverage: "Unresolved" } &&
            WindowsProcessorTopology.CountPackages([.. x64Package, 0], 8) is { Count: null, Coverage: "Unresolved" } &&
            WindowsProcessorTopology.CountPackages(new byte[WindowsProcessorTopology.MaximumBufferBytes + 1], 8) is
                { Count: null, Coverage: "Truncated" },
            "Truncated, malformed, and over-budget native topology never produce confident partial package counts");

        static byte[] CoreRow(ushort group, ulong mask)
        {
            var row = PackageRow(8, 1);
            BinaryPrimitives.WriteUInt32LittleEndian(row, WindowsProcessorTopology.ProcessorCoreRelation);
            BinaryPrimitives.WriteUInt64LittleEndian(row.AsSpan(32), mask);
            BinaryPrimitives.WriteUInt16LittleEndian(row.AsSpan(40), group);
            return row;
        }
        var physical = CoreRow(0, 0b0011);
        var otherGroup = CoreRow(1, 0b0011);
        check(Find("cpu", "systemPhysicalCoreCount") is { Value: 12, Unit: "count", ValueStatus: "Present" } &&
            Find("cpu", "topologyLogicalProcessorCount") is { Value: 24, ValueStatus: "Present" } &&
            Find("cpu", "systemActiveLogicalProcessors").Value is 128u,
            "The report keeps core relationships separate from scheduler-wide active processor counts");
        check(WindowsProcessorTopology.CountCores([.. physical, .. otherGroup], 8, trustMask: true) is
                { Cores: 2, LogicalProcessors: 4, CoreCoverage: "Present", LogicalCoverage: "Present" } &&
            WindowsProcessorTopology.CountCores([.. physical, .. otherGroup], 8, trustMask: false) is
                { Cores: 2, LogicalProcessors: null, CoreCoverage: "Present", LogicalCoverage: "NotSupported" },
            "Group-local masks may repeat across groups; untrustworthy WOW64 masks do not hide physical cores");
        check(WindowsProcessorTopology.CountCores([.. physical, .. CoreRow(0, 0b0010)], 8, trustMask: true) is
                { Cores: 2, LogicalProcessors: null, LogicalCoverage: "Unresolved" } &&
            WindowsProcessorTopology.CountCores([.. physical, 0], 8, trustMask: true) is
                { Cores: null, LogicalProcessors: null, CoreCoverage: "Unresolved" },
            "Overlapping masks invalidate the logical count; malformed records invalidate both counts");

        static byte[] CacheRow(byte level, uint bytes, int pointerSize = 8, ushort line = 64, uint type = 0)
        {
            byte[] data = new byte[40 + pointerSize + 8];
            BinaryPrimitives.WriteUInt32LittleEndian(data, WindowsProcessorTopology.ProcessorCacheRelation);
            BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(4), (uint)data.Length);
            data[8] = level;
            BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(10), line);
            BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(12), bytes);
            BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(16), type);
            return data;
        }
        check(Find("cpu:cache:L2", "cacheRecordCount").Value is 2 &&
            Find("cpu:cache:L2", "cacheObservedBytes") is { Value: 262_144UL, Unit: "bytes", ValueStatus: "Partial" } &&
            Find("cpu:cache:L2", "cacheOmittedSizeCount").Value is 1,
            "The report distinguishes a partial byte sum from fully observed cache records");
        var caches = WindowsProcessorTopology.SummarizeCaches([
            .. CacheRow(2, uint.MaxValue), .. CacheRow(1, 0), .. CacheRow(2, 2), .. CacheRow(4, 1024)], 8);
        check(caches is { Coverage: "Partial", UnknownLevels: 1 } && caches.Levels.Select(level => (level.Level, level.Records, level.ObservedBytes, level.OmittedSizes)).SequenceEqual([
                (1, 1, (ulong?)null, 1), (2, 2, (ulong?)uint.MaxValue + 2, 0)]) &&
            WindowsProcessorTopology.SummarizeCaches(CacheRow(3, 4096, 4), 4).Levels.Single().ObservedBytes == 4096,
            "Native cache records are counted and added by known level without 32-bit overflow or guessed sizes");
        check(WindowsProcessorTopology.SummarizeCaches(CacheRow(1, 4096)[..^1], 8) is
                { Coverage: "Unresolved", Levels.Count: 0 },
            "An incomplete native cache structure cannot yield a confident aggregate");

        var cacheGeometry = WindowsProcessorTopology.SummarizeCaches([
            .. CacheRow(1, 4096, line: 32, type: 0), .. CacheRow(1, 4096, line: 128, type: 2),
            .. CacheRow(1, 4096, line: 0, type: 2), .. CacheRow(1, 4096, line: 64, type: 999)], 8);
        check(cacheGeometry is { Coverage: "Partial" } && cacheGeometry.Levels.Single() is
                { MinLineBytes: 32, MaxLineBytes: 128, OmittedLineSizes: 1, KnownTypes: 2, OmittedTypes: 1 } &&
            Find("cpu:cache:L2", "cacheMinLineBytes") is { Value: (ushort)64, Unit: "bytes", ValueStatus: "Partial" } &&
            Find("cpu:cache:L2", "cacheDistinctKnownTypes").Value is 1,
            "Cache line ranges use positive native sizes and distinct type counts omit unknowns and duplicates");

        var noMemory = new WindowsHardwareCollector(() => true, () => null, (_, _) => "fixture", () => null,
            () => (0u, (ushort)1), () => 0, () => 0u);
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
            () => null, () => (1u, (ushort)1), () => -1, () => 65_536u);
        var negativePageResult = await negativePage.CollectAsync(default);
        check(new[] { missingMemory, negativePageResult }.All(collection => collection.Status == RunStatus.Partial &&
                collection.Observations.Single(item => item.Field == "systemPageSize") is
                    { Value: null, Unit: "bytes", ValueStatus: "Unresolved" }),
            "Zero and negative page sizes stay unresolved without discarding other partial evidence");

        check(missingMemory.Observations.Single(item => item.Field == "nativeAllocationGranularity") is
                { Value: null, Unit: "bytes", ValueStatus: "Unresolved" } &&
            negativePageResult.Observations.Single(item => item.Field == "nativeAllocationGranularity") is
                { Value: 65_536u, Unit: "bytes", ValueStatus: "Present" },
            "Unknown granularity never becomes a zero and does not depend on page size validity");
        var unsupported = new WindowsHardwareCollector(() => false, () => throw new InvalidOperationException(),
            (_, _) => throw new InvalidOperationException(), () => throw new InvalidOperationException(),
            () => throw new InvalidOperationException(), () => throw new InvalidOperationException(), () => throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "03") is WindowsHardwareCollector,
            "Module 03 registers an independent platform-guarded collector");
    }
    private static async Task CheckCpuAndDimmSupplyAsync(Action<bool, string> check)
    {
        var scopeId = Guid.NewGuid();
        var snapshot = Guid.NewGuid();
        var module = Guid.NewGuid();
        var socket = Guid.NewGuid();
        var cache = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.Zero);
        const CpuEvidenceCoverage complete = CpuEvidenceCoverage.Complete;
        var cpu = new SuppliedCpuInventory(scopeId, snapshot, now, complete, [new(socket, 4, 8)],
            complete, [new(cache, 3, 1048576)], [new(CpuClockKind.DeclaredNominal, 3200m, now),
                new(CpuClockKind.ObservedSample, 2000m, now)]);
        var first = new DimmComponentSample(module, 16UL << 30, 3200);
        var dimms = new SuppliedDimmInventory(scopeId, snapshot, now, complete, [first, first]);
        var approval = new ApprovedSuppliedHardwareScope(scopeId, snapshot, now.AddMinutes(-1), now.AddMinutes(1),
            [], [], [], IncludeCpuAndDimm: true);
        Task<Collection> Collect(SuppliedCpuInventory? cpuSupply, SuppliedDimmInventory? dimmSupply,
            ApprovedSuppliedHardwareScope? grant = null) =>
            new ScopedHardwareEvidenceCollector(grant ?? approval, (_, _) =>
                ValueTask.FromResult(new SuppliedHardwareScanInputs(Cpu: cpuSupply, Dimms: dimmSupply)),
                new HardwareFixtureTime(now)).CollectAsync(default);
        static object? Value(Collection report, string entity, string field) =>
            report.Observations.Single(item => item.Entity == entity && item.Field == field).Value;

        var paired = await Collect(cpu, dimms);
        check(paired.Status == RunStatus.Partial &&
            Value(paired, "hardware.cpu", "physicalCoreCount") is 4 &&
            Value(paired, "hardware.cpu.clock.DeclaredNominal", "maximumFrequency") is 3200m &&
            Value(paired, "hardware.cpu.clock.ObservedSample", "maximumFrequency") is 2000m &&
            Value(paired, "hardware.dimmCoverage", "observedModuleCount") is 1 &&
            Value(paired, "hardware.dimmCoverage", "completeCapacityBytes") is (16UL << 30) &&
            Value(paired, "hardware.dimmCoverage", "maximumConfiguredRate") is 3200u,
            "The supplied report keeps clock kinds, DIMM transfer rate and capacity separate under one approval.");

        var foreign = await Collect(cpu with { CapturedAt = now.AddMinutes(-2) }, dimms);
        var noDimms = await Collect(cpu, dimms with { Snapshot = Guid.NewGuid() });
        var denied = await Collect(cpu, dimms, approval with { IncludeCpuAndDimm = false });
        check(!foreign.Observations.Any(item => item.Entity == "hardware.cpu") &&
            Value(foreign, "hardware.dimmCoverage", "completeCapacityBytes") is (16UL << 30) &&
            !noDimms.Observations.Any(item => item.Entity == "hardware.dimmCoverage") &&
            Value(noDimms, "hardware.cpu", "logicalProcessorCount") is 8 &&
            denied.Status == RunStatus.Skipped,
            "Approval and time gate the CPU and DIMM samples independently.");

        var partial = await Collect(null, dimms with { Modules = [first, new(Guid.NewGuid(), null, 100000)] });
        var conflict = await Collect(null, dimms with { Modules = [first, first with { CapacityBytes = 8192 }] });
        var overflow = await Collect(null, dimms with { Modules = [first with { CapacityBytes = ulong.MaxValue },
            new(Guid.NewGuid(), 1, 3200)] });
        check(Value(partial, "hardware.dimmCoverage", "completeCapacityBytes") is null &&
            Value(partial, "hardware.dimmCoverage", "invalidConfiguredRateCount") is 1 &&
            Value(conflict, "hardware.dimmCoverage", "inventoryCoverage") is "InvalidOrConflicting" &&
            Value(overflow, "hardware.dimmCoverage", "completeCapacityBytes") is null &&
            Value(overflow, "hardware.dimmCoverage", "capacitySumOverflow") is true,
            "Partial, conflicting and overflowing samples cannot imply a full installed module total.");

        var independent = await Collect(cpu with
        {
            Sockets = [new(socket, 4, null)],
            Caches = null,
            Clocks = [new(CpuClockKind.DeclaredNominal, 3200m, now),
                new(CpuClockKind.ObservedSample, 2000m, now.AddMinutes(-2))]
        }, dimms);
        check(Value(independent, "hardware.cpu", "physicalCoreCount") is 4 &&
            Value(independent, "hardware.cpu", "logicalProcessorCount") is null &&
            Value(independent, "hardware.cpu", "cacheCoverage") is "Unavailable" &&
            Value(independent, "hardware.cpu.clock.DeclaredNominal", "maximumFrequency") is 3200m &&
            Value(independent, "hardware.cpu.clock.ObservedSample", "maximumFrequency") is null,
            "Missing sibling CPU fields and missing cache evidence preserve other fields; pre-window clocks are not used.");
        var oversizedCpu = await Collect(cpu with { Sockets = Enumerable.Repeat(cpu.Sockets![0], 257).ToArray() }, dimms);
        check(Value(oversizedCpu, "hardware.cpu", "socketCoverage") is "LimitExceeded" &&
            Value(oversizedCpu, "hardware.cpu", "observedSocketCount") is null &&
            Value(oversizedCpu, "hardware.cpu.cache.L3", "capacityTotal") is 1048576L &&
            Value(oversizedCpu, "hardware.cpu.clock.ObservedSample", "maximumFrequency") is 2000m,
            "Rejected socket input cannot suppress accepted cache or clock evidence.");

        var empty = await Collect(cpu, dimms with { Modules = [] });
        var unavailable = await Collect(cpu, null);
        var malformed = await Collect(cpu, dimms with { Modules = null });
        var oversizedDimms = await Collect(cpu, dimms with
        {
            Modules = Enumerable.Repeat(first, HardwareComponentSample.MaxDimms + 1).ToArray()
        });
        check(Value(empty, "hardware.dimmCoverage", "inventoryCoverage") is "Complete" &&
            Value(empty, "hardware.dimmCoverage", "observedModuleCount") is 0 &&
            Value(empty, "hardware.dimmCoverage", "completeCapacityBytes") is 0UL &&
            Value(unavailable, "hardware.dimmCoverage", "inventoryCoverage") is "Unavailable" &&
            Value(malformed, "hardware.dimmCoverage", "inventoryCoverage") is "InvalidOrConflicting" &&
            Value(oversizedDimms, "hardware.dimmCoverage", "inventoryCoverage") is "LimitExceeded" &&
            new[] { unavailable, malformed, oversizedDimms }.All(report => !report.Observations.Any(item =>
                item is { Entity: "hardware.dimmCoverage", Field: "observedModuleCount" or "completeCapacityBytes" })),
            "Explicit complete empty evidence differs from unavailable, malformed and oversized DIMM inventories.");

        string json = System.Text.Json.JsonSerializer.Serialize(paired);
        check(new[] {scopeId, snapshot, module, socket, cache}.All(id =>
            !json.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase)),
            "CPU and DIMM reports never expose internal scope or inventory identifiers.");
    }

    private static async Task CheckScopedHardwareAsync(Action<bool, string> check)
    {
        var scopeId = Guid.NewGuid();
        var snapshot = Guid.NewGuid();
        var display = new ApprovedDisplayPair(Guid.NewGuid(), Guid.NewGuid());
        var battery = Guid.NewGuid();
        var drive = Guid.NewGuid();
        var foreign = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.Zero);
        var clock = new HardwareFixtureTime(now);
        var batteryIds = new[] { battery };
        var approval = new ApprovedSuppliedHardwareScope(scopeId, snapshot, now.AddMinutes(-1), now.AddMinutes(1),
            [display], batteryIds, [drive]);
        var inputs = new SuppliedHardwareScanInputs(
            [new(scopeId, snapshot, display.Adapter, now, SuppliedGraphicsCoverage.Observed, 0)],
            [new(scopeId, snapshot, display, now, SuppliedGraphicsCoverage.Observed, 1920, 1080, 59940)],
            [new(foreign, snapshot, battery, now, SuppliedBatteryField.PowerState, SuppliedBatteryCoverage.Observed,
                Power: SuppliedBatteryPowerState.Charging),
            new(scopeId, snapshot, battery, now.AddMinutes(-2), SuppliedBatteryField.DesignCapacity,
                SuppliedBatteryCoverage.Observed, 50000),
            new(scopeId, snapshot, battery, now, SuppliedBatteryField.RemainingCapacity,
                SuppliedBatteryCoverage.Observed, 0)],
            [new(scopeId, drive, now, SuppliedHardwareDriveKind.Virtual)],
            [new(scopeId, drive, now, DriveTemperatureCoverage.Unsupported)]);
        int calls = 0;
        bool original = false;
        ValueTask<SuppliedHardwareScanInputs> Supply(ApprovedSuppliedHardwareScope grant, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            calls++;
            original = grant.Scope == scopeId && grant.Batteries.SequenceEqual([battery]);
            return ValueTask.FromResult(inputs);
        }

        var blank = new ScopedHardwareEvidenceCollector(approval with { Snapshot = Guid.Empty }, Supply, clock);
        var expired = new ScopedHardwareEvidenceCollector(approval with { ExpiresAt = now }, Supply, clock);
        check((await blank.CollectAsync(default)).Status == RunStatus.Skipped &&
              (await expired.CollectAsync(default)).Status == RunStatus.Skipped && calls == 0,
            "An invalid or expired approval cannot invoke a supplied hardware provider.");

        var valid = new ScopedHardwareEvidenceCollector(approval, Supply, clock);
        batteryIds[0] = foreign;
        var scan = await new Scanner(new CollectorRegistry([valid]), clock)
            .ScanAsync("fixture-machine", "custom", [valid.Descriptor], default);
        var all = scan.Runs.Single().Result.Observations;
        check(scan.Status == RunStatus.Partial && calls == 1 && original &&
            all.Any(row => row is { Field: "dedicatedMemoryBytes", Value: 0UL }) &&
            all.Any(row => row is { Field: "driveKind", Value: "Virtual" }) &&
            all.Any(row => row is { Entity: "hardware.approvedCoverage", Field: "battery", Value: "Partial" }) &&
            all.Any(row => row is { Field: "powerState", ValueStatus: "NotCollected" }) &&
            all.Any(row => row is { Field: "designCapacity", Value: null, ValueStatus: "Unresolved" }) &&
            all.Any(row => row is { Field: "remainingCapacity", Value: 0UL, ValueStatus: "Present" }) &&
            all.All(row => row.Value is not "Charging"),
            "A standard scan preserves independent sources, original scoped IDs and missing coverage.");

        var directory = Directory.CreateTempSubdirectory("emi-approved-scoped-hardware-");
        try
        {
            ReportWriter.Write(scan, directory);
            var report = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = File.ReadAllText(Path.Combine(directory.FullName, "summary.json"));
            check(report is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("dedicatedMemoryBytes", StringComparison.Ordinal) &&
                html.Contains("temperatureCelsius", StringComparison.Ordinal) &&
                new[] { scopeId, snapshot, display.Adapter, display.Display, battery, drive, foreign }.All(id =>
                    !html.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase) &&
                    !json.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase)),
                "Validated HTML and JSON combine scoped sources without revealing internal identifiers.");
        }
        finally { directory.Delete(recursive: true); }

        var late = new ScopedHardwareEvidenceCollector(approval, (_, _) =>
        {
            clock.Now = approval.ExpiresAt;
            return ValueTask.FromResult(inputs);
        }, clock);
        check((await late.CollectAsync(default)) is { ErrorCode: "HardwareEvidenceWindowClosed", Observations.Count: 0 },
            "Expiry after provider invocation drops all supplied observations before reporting.");
    }

    private static async Task CheckSuppliedTpmCapabilitiesAsync(Action<bool, string> check)
    {
        var scope = Guid.NewGuid();
        var snapshot = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.Zero);
        var approval = new ApprovedSuppliedHardwareScope(scope, snapshot, now.AddMinutes(-1), now.AddMinutes(1),
            [], [], [], IncludeTpmCapabilities: true);
        var clock = new HardwareFixtureTime(now);
        const SuppliedTpmReadStatus observed = SuppliedTpmReadStatus.Observed;
        var ready = new SuppliedTpmSample<bool>(scope, snapshot, now, observed, false);
        var version = new SuppliedTpmSample<SuppliedTpmSpecificationFamily>(scope, snapshot, now, observed,
            SuppliedTpmSpecificationFamily.Tpm20);
        int reads = 0;
        ScopedHardwareEvidenceCollector Collector(SuppliedTpmCapabilities? samples, ApprovedSuppliedHardwareScope? grant = null) =>
            new(grant ?? approval, (_, _) =>
            {
                reads++;
                return ValueTask.FromResult(new SuppliedHardwareScanInputs(Tpm: samples));
            }, clock);
        static Observation Get(Collection report, string field) =>
            report.Observations.Single(row => row.Entity == "hardware.approvedTpm" && row.Field == field);

        var deniedApproval = await Collector(new(ready, version), approval with { IncludeTpmCapabilities = false }).CollectAsync(default);
        check(deniedApproval.Status == RunStatus.Skipped && reads == 0,
            "TPM capability-only evidence must be explicitly approved before the provider runs.");

        var collector = Collector(new(ready, version));
        var scan = await new Scanner(new CollectorRegistry([collector]), clock)
            .ScanAsync("fixture-machine", "custom", [collector.Descriptor], default);
        var valid = scan.Runs.Single().Result;
        check(valid.Status == RunStatus.Partial &&
            Get(valid, "reportedReady") is { Value: false, ValueStatus: "Present" } &&
            Get(valid, "reportedSpecificationFamily") is { Value: "2.0", ValueStatus: "Present" } &&
            valid.Observations.Any(row => row is { Field: "tpm", Value: "Success" }),
            "Reported false readiness is distinct from missing evidence and does not erase the supplied specification family.");

        var denied = await Collector(new(ready with { Status = SuppliedTpmReadStatus.AccessDenied, Value = null },
            version with { Status = SuppliedTpmReadStatus.Unsupported, Value = null })).CollectAsync(default);
        var missing = await Collector(null).CollectAsync(default);
        check(Get(denied, "reportedReady") is { Value: null, ValueStatus: "NotAccessible" } &&
            Get(denied, "reportedSpecificationFamily") is { Value: null, ValueStatus: "NotSupported" } &&
            Get(missing, "reportedReady") is { Value: null, ValueStatus: "NotCollected" } &&
            Get(missing, "reportedSpecificationFamily") is { Value: null, ValueStatus: "NotCollected" },
            "Denied, unsupported and missing TPM capability evidence is not reported as false or a version.");

        var foreignId = Guid.NewGuid();
        var foreign = await Collector(new(ready with { Snapshot = foreignId }, version)).CollectAsync(default);
        var stale = await Collector(new(ready, version with { CapturedAt = approval.StartsAt.AddTicks(-1) })).CollectAsync(default);
        var malformed = await Collector(new(ready with { Status = SuppliedTpmReadStatus.Unsupported },
            version with { Value = (SuppliedTpmSpecificationFamily)999 })).CollectAsync(default);
        check(Get(foreign, "reportedReady") is { Value: null, ValueStatus: "Unresolved" } &&
            Get(foreign, "reportedSpecificationFamily").Value is "2.0" &&
            Get(stale, "reportedReady").Value is false &&
            Get(stale, "reportedSpecificationFamily") is { Value: null, ValueStatus: "Unresolved" } &&
            Get(malformed, "reportedReady") is { Value: null, ValueStatus: "Unresolved" } &&
            Get(malformed, "reportedSpecificationFamily") is { Value: null, ValueStatus: "Unresolved" },
            "Rejected or malformed capability samples cannot erase an independent valid sibling or imply presence.");

        var directory = Directory.CreateTempSubdirectory("emi-approved-tpm-");
        try
        {
            ReportWriter.Write(scan, directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = File.ReadAllText(Path.Combine(directory.FullName, "summary.json"));
            check(ReportValidator.LoadSnapshot(directory) is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("reportedSpecificationFamily", StringComparison.Ordinal) &&
                json.Contains("reportedReady", StringComparison.Ordinal) &&
                new[] {scope, snapshot}.All(id => !html.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase) &&
                    !json.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase)),
                "Standard offline reports carry normalized capability fields but no scope or snapshot references.");
        }
        finally { directory.Delete(recursive: true); }
    }

    private sealed class HardwareFixtureTime(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static void CheckSuppliedBatteryEvidence(Action<bool, string> check)
    {
        var scope = Guid.NewGuid();
        var snapshot = Guid.NewGuid();
        var battery = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.Zero);
        const SuppliedBatteryCoverage observed = SuppliedBatteryCoverage.Observed;
        var full = new SuppliedBatterySample(scope, snapshot, battery, now, SuppliedBatteryField.FullChargeCapacity, observed, 40000);
        var design = full with { Field = SuppliedBatteryField.DesignCapacity, EnergyMilliwattHours = 50000 };
        var remaining = full with { Field = SuppliedBatteryField.RemainingCapacity, EnergyMilliwattHours = 0 };
        var power = full with { Field = SuppliedBatteryField.PowerState, EnergyMilliwattHours = null,
            Power = SuppliedBatteryPowerState.Discharging };
        Collection Project(params SuppliedBatterySample[] rows) =>
            HardwareBatteryEvidenceReport.Project(scope, snapshot, now, [battery], rows);
        static Observation Get(Collection report, string field) => report.Observations.Single(row => row.Field == field);

        var valid = Project(design, full, remaining, power, remaining);
        check(valid.Status == RunStatus.Success &&
            Get(valid, "remainingCapacity") is { Value: 0UL, Unit: "mWh", ValueStatus: "Present" } &&
            Get(valid, "designCapacity").Value is 50000UL &&
            Get(valid, "powerState").Value is "Discharging" &&
            Get(valid, "chargePercent") is { Value: 0m, EvidenceType: "Inferred" },
            "A measured empty battery has zero remaining energy and zero charge, not missing coverage.");
        var denied = Project(design, full with { Coverage = SuppliedBatteryCoverage.AccessDenied, EnergyMilliwattHours = null },
            remaining, power with { Snapshot = Guid.NewGuid() });
        check(denied.Status == RunStatus.Partial &&
            Get(denied, "fullChargeCapacity").ValueStatus == "NotAccessible" &&
            Get(denied, "remainingCapacity").Value is 0UL &&
            Get(denied, "powerState").ValueStatus == "NotCollected" &&
            Get(denied, "chargePercent") is { Value: null, ValueStatus: "NotComparable" },
            "Denied capacity and cross-snapshot power state cannot contaminate independent remaining energy or produce a percentage.");

        var incompatible = Project(design, full, remaining with { EnergyMilliwattHours = 50000 }, power);
        var stale = Project(design, full, remaining with { CapturedAt = now.AddMinutes(-6) }, power);
        var conflicting = Project(design, full, design with { EnergyMilliwattHours = 42000 }, remaining, power);
        check(Get(incompatible, "chargePercent") is { Value: null, ValueStatus: "Unresolved" } &&
            Get(stale, "chargePercent").ValueStatus == "Unresolved" &&
            Get(conflicting, "designCapacity").ValueStatus == "Unresolved" &&
            Get(conflicting, "chargePercent").Value is 0m,
            "Incompatible ratios or times leave charge unresolved; unrelated design conflict cannot suppress matched remaining and full energy.");

        var unsupported = Project(design, full, remaining, power with
            { Coverage = SuppliedBatteryCoverage.Unsupported, Power = null });
        var oversize = Project(Enumerable.Repeat(full, 129).ToArray());
        var invalid = HardwareBatteryEvidenceReport.Project(scope, snapshot, now, [battery, battery], [full]);
        string text = System.Text.Json.JsonSerializer.Serialize(valid);
        check(Get(unsupported, "powerState") is { Value: null, ValueStatus: "NotSupported" } &&
            oversize.ErrorCode == "BatteryEvidenceLimit" && invalid.Status == RunStatus.Skipped &&
            new[] {scope, snapshot, battery}.All(id => !text.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase)),
            "Unsupported power state stays distinct and scope or resource failures never expose identities.");
    }

    private static void CheckSuppliedDisplayEvidence(Action<bool, string> check)
    {
        var scope = Guid.NewGuid();
        var snapshot = Guid.NewGuid();
        var adapter = Guid.NewGuid();
        var first = new ApprovedDisplayPair(adapter, Guid.NewGuid());
        var second = new ApprovedDisplayPair(adapter, Guid.NewGuid());
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.Zero);
        const SuppliedGraphicsCoverage observed = SuppliedGraphicsCoverage.Observed;
        var memory = new SuppliedGraphicsMemory(scope, snapshot, adapter, now, observed, 0);
        var mode = new SuppliedDisplayMode(scope, snapshot, first, now, observed, 1920, 1080, 59940);
        var inactive = new SuppliedDisplayMode(scope, snapshot, second, now, SuppliedGraphicsCoverage.Unsupported);
        Collection Project(SuppliedGraphicsMemory[] gpu, SuppliedDisplayMode[] display) =>
            HardwareDisplayEvidenceReport.Project(scope, snapshot, now, [first, second], gpu, display);
        static Observation Get(Collection report, string entity, string field) =>
            report.Observations.Single(row => row.Entity == entity && row.Field == field);
        const string graphics = "hardware.approvedGraphics:1";
        const string display1 = "hardware.approvedDisplay:1";
        const string display2 = "hardware.approvedDisplay:2";

        var full = Project([memory], [inactive, mode, mode]);
        check(full.Status == RunStatus.Success && Get(full, graphics, "dedicatedMemoryBytes") is
            { Value: 0UL, ValueStatus: "Present" } &&
            Get(full, display1, "modeRefreshMilliHertz") is { Value: 59940u, Unit: "mHz" } &&
            Get(full, display2, "modeWidth") is { Value: null, ValueStatus: "NotSupported" } &&
            Get(full, display2, "approvedAdapterOrdinal") is { Value: 1, EvidenceType: "Configured" },
            "One supplied GPU has independent display evidence and a zero dedicated-memory reading stays real.");

        var partial = Project([memory with { Coverage = SuppliedGraphicsCoverage.AccessDenied, DedicatedBytes = null }],
            [mode with { RefreshMilliHertz = null }, inactive with { Snapshot = Guid.NewGuid() }]);
        check(partial.Status == RunStatus.Partial &&
            Get(partial, graphics, "dedicatedMemoryBytes").ValueStatus == "NotAccessible" &&
            Get(partial, display1, "modeWidth").Value is 1920u &&
            Get(partial, display1, "modeRefreshMilliHertz").ValueStatus == "Missing" &&
            Get(partial, display2, "modeWidth").ValueStatus == "NotCollected",
            "A denied memory sample, missing refresh rate and cross-snapshot display remain separate.");
        var invalid = Project([memory with { CapturedAt = now.AddSeconds(1) }],
            [mode, mode with { Width = 1280 }, inactive with { Coverage = observed, Width = 0, Height = 1080 }]);
        check(invalid.Status == RunStatus.Partial &&
            Get(invalid, graphics, "dedicatedMemoryBytes").ValueStatus == "Unresolved" &&
            Get(invalid, display1, "modeWidth").ValueStatus == "Unresolved" &&
            Get(invalid, display2, "modeWidth").ValueStatus == "Unresolved",
            "Future captures, conflicting modes and invalid dimensions cannot appear as observed.");
        var invalidRefresh = Project([memory], [mode with { RefreshMilliHertz = 0 }, inactive]);
        var oldMode = HardwareDisplayEvidenceReport.Project(scope, snapshot, now, [first], [memory],
            [mode with { CapturedAt = now.AddMinutes(-2) }], now.AddMinutes(-1));
        check(invalidRefresh.Status == RunStatus.Partial &&
            Get(invalidRefresh, display1, "modeWidth") is { Value: 1920u, ValueStatus: "Present" } &&
            Get(invalidRefresh, display1, "modeHeight") is { Value: 1080u, ValueStatus: "Present" } &&
            Get(invalidRefresh, display1, "modeRefreshMilliHertz") is { Value: null, ValueStatus: "Unresolved" } &&
            Get(oldMode, display1, "modeWidth") is { Value: null, ValueStatus: "Unresolved" } &&
            Get(oldMode, graphics, "dedicatedMemoryBytes") is { Value: 0UL, ValueStatus: "Present" },
            "An invalid display field or out-of-window display leaves sibling measurements intact.");
        var budget = Project(Enumerable.Repeat(memory, 129).ToArray(), [mode, inactive]);
        var modeBudget = Project([memory], Enumerable.Repeat(mode, 129).ToArray());
        var bothBudget = Project(Enumerable.Repeat(memory, 129).ToArray(), Enumerable.Repeat(mode, 129).ToArray());
        var exactBudget = Project(Enumerable.Repeat(memory, 128).ToArray(),
            [.. Enumerable.Repeat(mode, 127), inactive]);
        var absent = Project([], []);
        check(budget.ErrorCode == "GraphicsEvidenceLimitExceeded" &&
            Get(budget, graphics, "dedicatedMemoryBytes") is { Value: null, ValueStatus: "Unresolved" } &&
            Get(budget, display1, "modeWidth") is { Value: 1920u, ValueStatus: "Present" },
            "An exceeded graphics budget is distinct from absent evidence and preserves display observations.");
        check(modeBudget.Status == RunStatus.Partial && modeBudget.ErrorCode == "DisplayEvidenceLimitExceeded" &&
            Get(modeBudget, graphics, "dedicatedMemoryBytes") is { Value: 0UL, ValueStatus: "Present" } &&
            Get(modeBudget, display1, "modeWidth") is { Value: null, ValueStatus: "Unresolved" } &&
            Get(modeBudget, display2, "modeHeight") is { Value: null, ValueStatus: "Unresolved" },
            "An exceeded display budget invalidates only display evidence.");
        check(bothBudget.Status == RunStatus.Partial && bothBudget.ErrorCode == "GraphicsAndDisplayEvidenceLimitExceeded" &&
            Get(bothBudget, graphics, "dedicatedMemoryBytes").ValueStatus == "Unresolved" &&
            Get(bothBudget, display1, "modeWidth").ValueStatus == "Unresolved",
            "Both exceeded budgets remain explicit.");
        check(exactBudget.Status == RunStatus.Success && exactBudget.ErrorCode is null &&
            absent.Status == RunStatus.Partial && absent.ErrorCode is null &&
            Get(absent, graphics, "dedicatedMemoryBytes").ValueStatus == "NotCollected",
            "Exactly 128 supplied records are accepted; no supplied records are not a budget error.");
        var withoutScope = HardwareDisplayEvidenceReport.Project(scope, snapshot, now, [first, first], [memory], [mode]);
        string text = System.Text.Json.JsonSerializer.Serialize(full);
        check(budget.Status == RunStatus.Partial && Get(budget, display1, "modeWidth").Value is 1920u &&
            withoutScope.Status == RunStatus.Skipped && new[] {scope, snapshot, adapter, first.Display, second.Display}.All(id =>
                !text.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase)),
            "Budget loss preserves the independent display source and opaque identities stay out of output.");
    }

    private static void CheckSuppliedDriveEvidence(Action<bool, string> check)
    {
        var scope = Guid.NewGuid();
        var physical = Guid.NewGuid();
        var virtualDrive = Guid.NewGuid();
        var foreign = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.Zero);
        var kinds = new SuppliedHardwareDrive[]
        {
            new(scope, virtualDrive, now, SuppliedHardwareDriveKind.Virtual),
            new(scope, physical, now, SuppliedHardwareDriveKind.Physical)
        };
        var measured = new SuppliedDriveTemperature(scope, physical, now, DriveTemperatureCoverage.Observed, 0);
        var unsupported = new SuppliedDriveTemperature(scope, virtualDrive, now, DriveTemperatureCoverage.Unsupported);
        Collection Project(SuppliedHardwareDrive[] labels, SuppliedDriveTemperature[] temperatures) =>
            HardwareDriveEvidenceReport.Project(scope, now.AddMinutes(-1), now, [physical, virtualDrive], labels, temperatures);
        static Observation Get(Collection report, int drive, string field) =>
            report.Observations.Single(o => o.Entity == $"hardware.approvedDrive:{drive}" && o.Field == field);

        var valid = Project(kinds, [unsupported, measured, measured]);
        check(valid.Status == RunStatus.Success &&
              Get(valid, 1, "driveKind").Value is "Physical" && Get(valid, 2, "driveKind").Value is "Virtual" &&
              Get(valid, 1, "temperatureCelsius") is { Value: 0.0, Unit: "Celsius", ValueStatus: "Present", Classification: DataClassification.Restricted } &&
              Get(valid, 2, "temperatureCelsius") is { Value: null, ValueStatus: "NotSupported" },
            "A measured zero differs from an unsupported sensor, independently of drive kind.");

        var denied = Project(kinds, [measured with { Coverage = DriveTemperatureCoverage.AccessDenied, Celsius = null }]);
        var invalid = Project([kinds[1]], [measured with { Celsius = double.NaN },
            unsupported with { Celsius = 0 }]);
        check(denied.Status == RunStatus.Partial &&
              Get(denied, 1, "temperatureCelsius").ValueStatus == "NotAccessible" &&
              Get(denied, 2, "temperatureCelsius").ValueStatus == "NotCollected" &&
              Get(invalid, 1, "temperatureCelsius").ValueStatus == "Unresolved" &&
              Get(invalid, 2, "temperatureCelsius").ValueStatus == "Unresolved" &&
              Get(invalid, 2, "driveKind").ValueStatus == "NotCollected",
            "Denial, missing status and contradictory or invalid sensor measurements remain distinct.");

        var mixed = Project([.. kinds, kinds[1] with { Kind = SuppliedHardwareDriveKind.Virtual }],
            [unsupported with { Scope = foreign }, measured with { CapturedAt = now.AddMinutes(-2) }]);
        check(mixed.Status == RunStatus.Partial && Get(mixed, 1, "driveKind").ValueStatus == "Unresolved" &&
              Get(mixed, 2, "driveKind").Value is "Virtual" &&
              Get(mixed, 1, "temperatureCelsius").Value is null && Get(mixed, 2, "temperatureCelsius").Value is null,
            "Conflicting classifications affect only that drive and stale or foreign measurements supply no values.");

        var deniedKind = kinds[1] with
        {
            Kind = SuppliedHardwareDriveKind.Unknown, Coverage = DriveClassificationCoverage.AccessDenied
        };
        var unavailableKinds = Project([deniedKind, kinds[0] with
        {
            Kind = SuppliedHardwareDriveKind.Unknown, Coverage = DriveClassificationCoverage.Unsupported
        }], [measured, unsupported]);
        var contradictoryKind = Project([deniedKind with { Kind = SuppliedHardwareDriveKind.Physical }, kinds[0]],
            [measured, unsupported]);
        var unknownKind = Project([deniedKind with { Coverage = DriveClassificationCoverage.Observed }], [measured]);
        check(unavailableKinds.Status == RunStatus.Partial &&
              Get(unavailableKinds, 1, "driveKind") is { Value: null, ValueStatus: "NotAccessible" } &&
              Get(unavailableKinds, 2, "driveKind") is { Value: null, ValueStatus: "NotSupported" } &&
              Get(unavailableKinds, 1, "temperatureCelsius") is { Value: 0.0, ValueStatus: "Present" } &&
              Get(contradictoryKind, 1, "driveKind") is { Value: null, ValueStatus: "Unresolved" } &&
              Get(unknownKind, 1, "driveKind") is { Value: null, ValueStatus: "Unresolved" },
            "Denied, unsupported and ambiguous drive kinds do not become physical or virtual classifications, even with a readable sensor.");

        static int Count(Collection report, string field) => (int)report.Observations.Single(row =>
            row.Entity == "hardware.approvedDriveCoverage" && row.Field == field).Value!;
        check(Count(valid, "approvedDriveCount") == 2 && Count(valid, "observedPhysicalDriveCount") == 1 &&
              Count(valid, "observedVirtualDriveCount") == 1 && Count(valid, "unclassifiedApprovedDriveCount") == 0 &&
              Count(contradictoryKind, "observedPhysicalDriveCount") == 0 &&
              Count(contradictoryKind, "observedVirtualDriveCount") == 1 &&
              Count(contradictoryKind, "unclassifiedApprovedDriveCount") == 1 &&
              Count(unavailableKinds, "unclassifiedApprovedDriveCount") == 2,
            "Approved-drive totals reconcile observed classes and unclassified drives without implying host-wide absence.");

        var oversized = Project(kinds, Enumerable.Repeat(measured, 129).ToArray());
        var noSensors = Project(kinds, []);
        var rejectedKinds = Project(Enumerable.Repeat(kinds[0], 129).ToArray(), [measured]);
        var unapproved = HardwareDriveEvidenceReport.Project(scope, now, now, [physical, physical], kinds, [measured]);
        string text = System.Text.Json.JsonSerializer.Serialize(valid);
        check(oversized.Status == RunStatus.Partial && Get(oversized, 1, "driveKind").Value is "Physical" &&
              Get(oversized, 1, "temperatureCelsius").ValueStatus == "Unresolved" &&
              oversized.Observations.Any(row => row is { Field: "temperatureSourceCoverage", Value: "LimitExceeded" }) &&
              Get(noSensors, 1, "temperatureCelsius").ValueStatus == "NotCollected" &&
              noSensors.Observations.Any(row => row is { Field: "temperatureSourceCoverage", Value: "NotSupplied" }) &&
              rejectedKinds.Observations.Any(row => row is { Field: "classificationSourceCoverage", Value: "LimitExceeded" }) &&
              Get(rejectedKinds, 1, "driveKind") is { Value: null, ValueStatus: "Unresolved" } &&
              Get(rejectedKinds, 1, "temperatureCelsius").Value is 0.0 &&
              unapproved.Status == RunStatus.Skipped && new[] {scope, physical, virtualDrive}.All(id =>
                  !text.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase)),
            "Sensor budget failure preserves independent drive classification, and outputs omit opaque identifiers.");
    }

    private static void CheckHardwareComponents(Action<bool, string> check)
    {
        var a = Guid.Parse("247a0feb-42f3-4848-bccf-92397390d34b");
        var b = Guid.Parse("956e3194-b535-4029-a724-d5d37b049f6c");
        var c = Guid.Parse("0a700256-0a47-4a2d-85c1-a00bd023401a");
        var sample = HardwareComponentSample.Summarize([
            new(a, 16_000_000_000ul, 3200), new(b, null, 4800), new(c, 0, null)
        ], [
            new(a, ProcessorClockKind.DeclaredBase, 2800),
            new(a, ProcessorClockKind.DeclaredMaximum, 4600),
            new(a, ProcessorClockKind.ObservedCurrent, 0),
            new(b, ProcessorClockKind.ObservedCurrent, 1500),
            new(c, ProcessorClockKind.ObservedCurrent, null)
        ]);
        check(sample is { DimmsSampled: 3, CapacitiesReported: 1, CapacitiesUnavailable: 1,
                CapacitiesInvalid: 1, SumOfReportedCapacityBytes: 16_000_000_000ul } &&
            sample.ConfiguredDimmRatesMtPerSecond.SequenceEqual([3200u, 4800u]),
            "Known module capacity is a partial observed sum, distinct from configured memory transfer rates");
        check(sample.ProcessorClocks is [
            { Kind: ProcessorClockKind.DeclaredBase, MinimumMhz: 2800 },
            { Kind: ProcessorClockKind.DeclaredMaximum, MaximumMhz: 4600 },
            { Kind: ProcessorClockKind.ObservedCurrent, Reported: 1, Invalid: 1, Unavailable: 1, MinimumMhz: 1500 }],
            "Declared base, declared maximum and actually supplied current clock samples do not substitute for each other");
        check(HardwareComponentSample.Summarize([new(a, ulong.MaxValue, null), new(b, 1, null)], []) is
                { SumOfReportedCapacityBytes: null, CapacitySumOverflow: true } &&
            HardwareComponentSample.Summarize([], []) is { SumOfReportedCapacityBytes: null, DimmsSampled: 0 },
            "An overflowed or unavailable total does not become an observed zero capacity");
    }


    private static void CheckNativeCpuDimms(Action<bool, string> check)
    {
        var at = new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero);
        var cpus = new WindowsCpuDimmInventory.Sample<WindowsCpuDimmInventory.Cpu>("Observed",
            [new(8, 16, 3000, 4500), new(8, 4, 0, null)]);
        var dimms = new WindowsCpuDimmInventory.Sample<WindowsCpuDimmInventory.Dimm>("Observed",
            [new(8589934592UL, 3200), new(8589934592UL, 0)]);
        var rows = WindowsCpuDimmInventory.Project(cpus, dimms, at, at.AddSeconds(1));
        check(rows.Any(o => o is { Entity: "cpu:firmware:1", Field: "firmwareReportedCurrentClock", Value: 3000u, Unit: "MHz", EvidenceType: "Configured" }) &&
            rows.Any(o => o is { Entity: "cpu:firmware:2", Field: "reportedLogicalProcessorCount", Value: null }) &&
            rows.Any(o => o is { Entity: "cpu:firmware", Field: "inventoryCoverage", Value: "Partial" }),
            "Firmware clock labels are not measured frequencies; contradictory counts remain unresolved.");
        check(rows.Any(o => o is { Entity: "memory:modules", Field: "knownCapacitySubtotal", Value: 17179869184UL }) &&
            rows.Any(o => o is { Entity: "memory:modules", Field: "observedModuleCount", Value: 2 }) &&
            rows.Any(o => o is { Entity: "memory:module:2", Field: "providerConfiguredClock", Value: null }) &&
            rows.Any(o => o is { Entity: "memory:modules", Field: "inventoryCoverage", Value: "Partial" }),
            "Equal-capacity modules are distinct; missing speed does not erase capacity.");
        var denied = WindowsCpuDimmInventory.Project(new("AccessDenied", []), dimms, at, at);
        check(denied.Any(o => o is { Entity: "cpu:firmware", Field: "observedProcessorRecordCount", Value: null }) &&
            denied.Any(o => o is { Entity: "memory:modules", Field: "observedModuleCount", Value: 2 }),
            "Independent DIMM evidence survives a CPU-source denial.");
        var overflow = WindowsCpuDimmInventory.Project(cpus,
            new("Observed", [new(ulong.MaxValue, 1), new(1, 1)]), at, at);
        check(overflow.Any(o => o is { Field: "knownCapacitySubtotal", Value: null }) &&
            overflow.Any(o => o is { Field: "capacityCoverageComplete", Value: false }),
            "Overflow cannot become a plausible capacity total.");
        check(WindowsCpuDimmInventory.ToULong("8589934592") == 8589934592UL &&
            WindowsCpuDimmInventory.ToULong("0") is null &&
            WindowsCpuDimmInventory.ToULong("-1") is null &&
            WindowsCpuDimmInventory.ToUInt("4294967296") is null &&
            WindowsCpuDimmInventory.ToULong(1.5) is null,
            "WMI numeric variants are bounded without rounding or signed conversion.");
    }
}
