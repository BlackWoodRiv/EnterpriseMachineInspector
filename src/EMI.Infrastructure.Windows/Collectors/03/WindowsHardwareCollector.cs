using System.Runtime.InteropServices;
using System.Security;
using EMI.Abstractions;
using EMI.Domain;
using Microsoft.Win32;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed partial class WindowsHardwareCollector : ICollector
{
    private const string BiosPath = @"HARDWARE\DESCRIPTION\System\BIOS";
    private const string ProcessorZeroPath = @"HARDWARE\DESCRIPTION\System\CentralProcessor\0";
    private const ushort AllProcessorGroups = 0xffff;
    private static readonly (string Entity, string Field, string Path, string RegistryName)[] HardwareFields =
    [
        ("system", "manufacturer", BiosPath, "SystemManufacturer"),
        ("system", "productName", BiosPath, "SystemProductName"),
        ("board", "manufacturer", BiosPath, "BaseBoardManufacturer"),
        ("board", "productName", BiosPath, "BaseBoardProduct"),
        ("bios", "vendor", BiosPath, "BIOSVendor"),
        ("bios", "version", BiosPath, "BIOSVersion"),
        ("bios", "releaseDateLabel", BiosPath, "BIOSReleaseDate"),
        ("cpu:0", "modelName", ProcessorZeroPath, "ProcessorNameString"),
        ("cpu:0", "vendorIdentifier", ProcessorZeroPath, "VendorIdentifier")
    ];

    private readonly Func<bool> isSupported;
    private readonly Func<(ulong Total, ulong Available)?> readMemory;
    private readonly Func<string, string, object?> readRegistry;
    private readonly Func<ulong?> readInstalledKilobytes;
    private readonly Func<(uint LogicalProcessors, ushort Groups)> readActiveProcessors;
    private readonly Func<int> readPageSize;
    private readonly Func<uint> readAllocationGranularity;
    private readonly Func<CancellationToken, WindowsProcessorTopology.PackageAssessment> readPackages;
    private readonly Func<CancellationToken, WindowsProcessorTopology.CoreAssessment> readCores;
    private readonly Func<CancellationToken, WindowsProcessorTopology.CacheAssessment> readCaches;
    private readonly Func<CancellationToken, IReadOnlyList<Observation>> readCpuDimms;
    private readonly Func<CancellationToken, IReadOnlyList<Observation>> readPowerStatus;
    private readonly Func<CancellationToken, IReadOnlyList<Observation>> readDisks;
    private readonly Func<CancellationToken, IReadOnlyList<Observation>> readPeripherals;

    public WindowsHardwareCollector() : this(OperatingSystem.IsWindows, ReadMemory, ReadRegistry, ReadInstalledKilobytes,
        ReadActiveProcessors, static () => Environment.SystemPageSize, ReadAllocationGranularity,
        WindowsProcessorTopology.ReadPackages, WindowsProcessorTopology.ReadCores, WindowsProcessorTopology.ReadCaches,
        WindowsCpuDimmInventory.Read, WindowsSystemPowerStatus.Read, WindowsDiskInventory.Read, WindowsPeripheralInventory.Read)
    {
    }

    internal WindowsHardwareCollector(Func<bool> isSupported, Func<(ulong Total, ulong Available)?> readMemory,
        Func<string, string, object?> readRegistry, Func<ulong?> readInstalledKilobytes,
        Func<(uint LogicalProcessors, ushort Groups)> readActiveProcessors, Func<int> readPageSize,
        Func<uint> readAllocationGranularity,
        Func<CancellationToken, WindowsProcessorTopology.PackageAssessment>? readPackages = null,
        Func<CancellationToken, WindowsProcessorTopology.CoreAssessment>? readCores = null,
        Func<CancellationToken, WindowsProcessorTopology.CacheAssessment>? readCaches = null,
        Func<CancellationToken, IReadOnlyList<Observation>>? readCpuDimms = null,
        Func<CancellationToken, IReadOnlyList<Observation>>? readPowerStatus = null,
        Func<CancellationToken, IReadOnlyList<Observation>>? readDisks = null,
        Func<CancellationToken, IReadOnlyList<Observation>>? readPeripherals = null)
    {
        this.isSupported = isSupported;
        this.readMemory = readMemory;
        this.readRegistry = readRegistry;
        this.readInstalledKilobytes = readInstalledKilobytes;
        this.readActiveProcessors = readActiveProcessors;
        this.readPageSize = readPageSize;
        this.readAllocationGranularity = readAllocationGranularity;
        this.readPackages = readPackages ?? (_ => new(null, "NotCollected"));
        this.readCores = readCores ?? (_ => new(null, null, "NotCollected", "NotCollected"));
        this.readCaches = readCaches ?? (_ => new("NotCollected", [], 0));
        this.readCpuDimms = readCpuDimms ?? (_ => []);
        this.readPowerStatus = readPowerStatus ?? (_ => []);
        this.readDisks = readDisks ?? (_ => []);
        this.readPeripherals = readPeripherals ?? (_ => []);
    }

    public CollectorDescriptor Descriptor { get; } = new("03", "Hardware");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!isSupported())
            return Task.FromResult(new Collection(RunStatus.NotSupported, "Live collection requires Windows.", []));

        var memory = readMemory();
        cancellationToken.ThrowIfCancellationRequested();
        var installedKilobytes = readInstalledKilobytes();
        // Windows reports this SMBIOS value in units of 1024 bytes.
        ulong? installedBytes = installedKilobytes is > 0 and <= ulong.MaxValue / 1024
            ? installedKilobytes.Value * 1024
            : null;
        string installedStatus = installedBytes.HasValue ? "Present"
            : installedKilobytes.HasValue ? "Unresolved" : "NotAccessible";
        cancellationToken.ThrowIfCancellationRequested();
        var (logicalProcessors, groups) = readActiveProcessors();
        cancellationToken.ThrowIfCancellationRequested();
        // Environment.SystemPageSize reports the OS memory page size in bytes, not allocation granularity.
        int pageSize = readPageSize();
        cancellationToken.ThrowIfCancellationRequested();
        uint granularity = readAllocationGranularity();
        cancellationToken.ThrowIfCancellationRequested();
        var packages = readPackages(cancellationToken);
        cancellationToken.ThrowIfCancellationRequested();
        var cores = readCores(cancellationToken);
        cancellationToken.ThrowIfCancellationRequested();
        var caches = readCaches(cancellationToken);
        var now = DateTimeOffset.UtcNow;
        var observations = new List<Observation>
        {
            new("cpu", "processVisibleLogicalProcessors", Environment.ProcessorCount,
                "Environment.ProcessorCount", now, "count"),
            new("cpu", "systemActiveLogicalProcessors", logicalProcessors == 0 ? null : logicalProcessors,
                "GetActiveProcessorCount(ALL_PROCESSOR_GROUPS)", now, "count", logicalProcessors == 0 ? "Unresolved" : "Present"),
            new("cpu", "systemProcessorPackageCount", packages.Count,
                "GetLogicalProcessorInformationEx.RelationProcessorPackage", now, "count", packages.Coverage),
            new("cpu", "systemPhysicalCoreCount", cores.Cores,
                "GetLogicalProcessorInformationEx.RelationProcessorCore", now, "count", cores.CoreCoverage),
            new("cpu", "topologyLogicalProcessorCount", cores.LogicalProcessors,
                "GetLogicalProcessorInformationEx.RelationProcessorCore", now, "count", cores.LogicalCoverage),
            new("cpu", "systemActiveProcessorGroups", groups == 0 ? null : groups,
                "GetActiveProcessorGroupCount", now, "count", groups == 0 ? "Unresolved" : "Present"),
            new("memory", "systemPageSize", pageSize > 0 ? pageSize : null,
                "Environment.SystemPageSize", now, "bytes", pageSize > 0 ? "Present" : "Unresolved"),
            new("memory", "nativeAllocationGranularity", granularity == 0 ? null : granularity,
                "GetNativeSystemInfo.dwAllocationGranularity", now, "bytes", granularity == 0 ? "Unresolved" : "Present"),
            new("memory", "installedPhysical", installedBytes, "GetPhysicallyInstalledSystemMemory", now, "bytes",
                installedStatus),
            new("memory", "usablePhysical", memory?.Total, "GlobalMemoryStatusEx", now, "bytes",
                memory is null ? "NotAccessible" : "Present"),
            new("memory", "availablePhysical", memory?.Available, "GlobalMemoryStatusEx", now, "bytes",
                memory is null ? "NotAccessible" : "Present")
        };

        ulong? usableBytes = memory?.Total;
        string memoryCoverage = (installedBytes, usableBytes) switch
        {
            (null, null) => "BothUnavailable",
            (null, _) => "InstalledUnavailable",
            (_, null) => "UsableUnavailable",
            (ulong installed, ulong usable) when usable > 0 && usable <= installed => "Comparable",
            _ => "Inconsistent"
        };
        const string memoryComparisonSource = "GetPhysicallyInstalledSystemMemory and GlobalMemoryStatusEx";
        observations.Add(new Observation("memory", "installedUsableMemoryCoverage", memoryCoverage,
            memoryComparisonSource, now, EvidenceType: "Inferred"));
        if (memoryCoverage == "Comparable" && installedBytes is ulong installedTotal && usableBytes is ulong usableTotal)
            observations.Add(new Observation("memory", "installedMinusUsablePhysical", installedTotal - usableTotal,
                memoryComparisonSource, now, "bytes", EvidenceType: "Inferred"));

        const string cacheSource = "GetLogicalProcessorInformationEx.RelationCache";
        observations.Add(new Observation("cpu:cache", "cacheTopologyCoverage", caches.Coverage,
            cacheSource, now, EvidenceType: "Inferred"));
        if (caches.Coverage is "Present" or "Partial")
            observations.Add(new Observation("cpu:cache", "unclassifiedCacheRecords", caches.UnknownLevels,
                cacheSource, now, "count", EvidenceType: "Inferred"));
        foreach (var level in caches.Levels)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string entity = $"cpu:cache:L{level.Level}";
            observations.Add(new Observation(entity, "cacheRecordCount", level.Records,
                cacheSource, now, "count", EvidenceType: "Inferred"));
            observations.Add(new Observation(entity, "cacheObservedBytes", level.ObservedBytes,
                cacheSource, now, "bytes", level.ObservedBytes is null ? "Unresolved" :
                level.OmittedSizes == 0 ? "Present" : "Partial", EvidenceType: "Inferred"));
            observations.Add(new Observation(entity, "cacheOmittedSizeCount", level.OmittedSizes,
                cacheSource, now, "count", EvidenceType: "Inferred"));
            string lineStatus = level.MinLineBytes is null ? "Unresolved" : level.OmittedLineSizes == 0 ? "Present" : "Partial";
            observations.Add(new Observation(entity, "cacheMinLineBytes", level.MinLineBytes,
                cacheSource, now, "bytes", lineStatus, EvidenceType: "Inferred"));
            observations.Add(new Observation(entity, "cacheMaxLineBytes", level.MaxLineBytes,
                cacheSource, now, "bytes", lineStatus, EvidenceType: "Inferred"));
            observations.Add(new Observation(entity, "cacheOmittedLineSizeCount", level.OmittedLineSizes,
                cacheSource, now, "count", EvidenceType: "Inferred"));
            observations.Add(new Observation(entity, "cacheDistinctKnownTypes", level.KnownTypes,
                cacheSource, now, "count", EvidenceType: "Inferred"));
            observations.Add(new Observation(entity, "cacheUnresolvedTypeCount", level.OmittedTypes,
                cacheSource, now, "count", EvidenceType: "Inferred"));
        }

        cancellationToken.ThrowIfCancellationRequested();
        observations.AddRange(readCpuDimms(cancellationToken));
        cancellationToken.ThrowIfCancellationRequested();
        observations.AddRange(readPowerStatus(cancellationToken));
        cancellationToken.ThrowIfCancellationRequested();
        observations.AddRange(readDisks(cancellationToken));
        cancellationToken.ThrowIfCancellationRequested();
        observations.AddRange(readPeripherals(cancellationToken));

        foreach (var (entity, field, path, registryName) in HardwareFields)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string? value = null;
            string status;
            try
            {
                object? raw = readRegistry(path, registryName);
                value = raw as string;
                status = raw is null ? "Missing" : value is null ? "Unresolved" : "Present";
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
            {
                status = "NotAccessible";
            }

            // Preserve the registry label verbatim. It may be a vendor placeholder.
            observations.Add(new Observation(entity, field, value, $@"Registry:HKLM\{path}\{registryName}",
                DateTimeOffset.UtcNow, ValueStatus: status, EvidenceType: "Configured"));
        }

        return Task.FromResult(new Collection(RunStatus.Partial,
            "Process-visible and system-wide active processor counts, installed and usable RAM, the OS memory page size and native allocation granularity, logical processor 0 labels, selected firmware registry metadata, aggregate system power status, and separate storage-provider disk inventory and bounded peripheral-provider metadata.",
            observations));
    }

    private static (ulong Total, ulong Available)? ReadMemory()
    {
        var memory = new MemoryStatus { Length = (uint)Marshal.SizeOf<MemoryStatus>() };
        return GlobalMemoryStatusEx(ref memory) ? (memory.TotalPhysical, memory.AvailablePhysical) : null;
    }

    private static ulong? ReadInstalledKilobytes() =>
        GetPhysicallyInstalledSystemMemory(out ulong kilobytes) ? kilobytes : null;

    // ALL_PROCESSOR_GROUPS includes active processors outside the caller's affinity.
    private static (uint LogicalProcessors, ushort Groups) ReadActiveProcessors() =>
        (GetActiveProcessorCount(AllProcessorGroups), GetActiveProcessorGroupCount());

    [LibraryImport("kernel32.dll")]
    private static partial uint GetActiveProcessorCount(ushort groupNumber);

    [LibraryImport("kernel32.dll")]
    private static partial ushort GetActiveProcessorGroupCount();

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetPhysicallyInstalledSystemMemory(out ulong totalMemoryInKilobytes);

    private static object? ReadRegistry(string path, string name)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException();
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = machine.OpenSubKey(path, writable: false);
        return key?.GetValue(name, defaultValue: null, RegistryValueOptions.DoNotExpandEnvironmentNames);
    }

    private static uint ReadAllocationGranularity()
    {
        GetNativeSystemInfo(out SystemInfo info);
        return info.AllocationGranularity;
    }

    // SYSTEM_INFO includes architecture-dependent pointer-sized fields. Only the granularity is emitted.
    // https://learn.microsoft.com/windows/win32/api/sysinfoapi/ns-sysinfoapi-system_info
    [StructLayout(LayoutKind.Sequential)]
    private struct SystemInfo
    {
        public uint ArchitectureAndReserved;
        public uint PageSize;
        public nint MinimumApplicationAddress;
        public nint MaximumApplicationAddress;
        public nuint ActiveProcessorMask;
        public uint NumberOfProcessors;
        public uint ProcessorType;
        public uint AllocationGranularity;
        public ushort ProcessorLevel;
        public ushort ProcessorRevision;
    }

    [LibraryImport("kernel32.dll")]
    private static partial void GetNativeSystemInfo(out SystemInfo info);

    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryStatus
    {
        public uint Length;
        public uint MemoryLoad;
        public ulong TotalPhysical;
        public ulong AvailablePhysical;
        public ulong TotalPageFile;
        public ulong AvailablePageFile;
        public ulong TotalVirtual;
        public ulong AvailableVirtual;
        public ulong AvailableExtendedVirtual;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GlobalMemoryStatusEx(ref MemoryStatus memoryStatus);
}
