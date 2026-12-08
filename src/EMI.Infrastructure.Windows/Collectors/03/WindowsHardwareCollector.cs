using System.Runtime.InteropServices;
using System.Security;
using EMI.Abstractions;
using EMI.Domain;
using Microsoft.Win32;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed partial class WindowsHardwareCollector : ICollector
{
    private const string BiosPath = @"HARDWARE\DESCRIPTION\System\BIOS";
    private static readonly (string Entity, string Field, string RegistryName)[] HardwareFields =
    [
        ("system", "manufacturer", "SystemManufacturer"),
        ("system", "productName", "SystemProductName"),
        ("board", "manufacturer", "BaseBoardManufacturer"),
        ("board", "productName", "BaseBoardProduct"),
        ("bios", "vendor", "BIOSVendor"),
        ("bios", "version", "BIOSVersion"),
        ("bios", "releaseDateLabel", "BIOSReleaseDate")
    ];

    private readonly Func<bool> isSupported;
    private readonly Func<(ulong Total, ulong Available)?> readMemory;
    private readonly Func<string, object?> readFirmware;

    public WindowsHardwareCollector() : this(OperatingSystem.IsWindows, ReadMemory, ReadFirmware)
    {
    }

    internal WindowsHardwareCollector(Func<bool> isSupported, Func<(ulong Total, ulong Available)?> readMemory,
        Func<string, object?> readFirmware)
    {
        this.isSupported = isSupported;
        this.readMemory = readMemory;
        this.readFirmware = readFirmware;
    }

    public CollectorDescriptor Descriptor { get; } = new("03", "Hardware");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!isSupported())
            return Task.FromResult(new Collection(RunStatus.NotSupported, "Live collection requires Windows.", []));

        var memory = readMemory();
        var now = DateTimeOffset.UtcNow;
        var observations = new List<Observation>
        {
            new("cpu", "processVisibleLogicalProcessors", Environment.ProcessorCount,
                "Environment.ProcessorCount", now, "count"),
            new("memory", "usablePhysical", memory?.Total, "GlobalMemoryStatusEx", now, "bytes",
                memory is null ? "NotAccessible" : "Present"),
            new("memory", "availablePhysical", memory?.Available, "GlobalMemoryStatusEx", now, "bytes",
                memory is null ? "NotAccessible" : "Present")
        };

        foreach (var (entity, field, registryName) in HardwareFields)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string? value = null;
            string status;
            try
            {
                object? raw = readFirmware(registryName);
                value = raw as string;
                status = raw is null ? "Missing" : value is null ? "Unresolved" : "Present";
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
            {
                status = "NotAccessible";
            }

            // Preserve firmware's registry label verbatim. It may be a vendor placeholder.
            observations.Add(new Observation(entity, field, value, $@"Registry:HKLM\{BiosPath}\{registryName}",
                DateTimeOffset.UtcNow, ValueStatus: status, EvidenceType: "Configured"));
        }

        return Task.FromResult(new Collection(RunStatus.Partial,
            "Process-visible logical CPUs, usable RAM and selected firmware registry metadata.",
            observations));
    }

    private static (ulong Total, ulong Available)? ReadMemory()
    {
        var memory = new MemoryStatus { Length = (uint)Marshal.SizeOf<MemoryStatus>() };
        return GlobalMemoryStatusEx(ref memory) ? (memory.TotalPhysical, memory.AvailablePhysical) : null;
    }

    private static object? ReadFirmware(string name)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException();
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = machine.OpenSubKey(BiosPath, writable: false);
        return key?.GetValue(name, defaultValue: null, RegistryValueOptions.DoNotExpandEnvironmentNames);
    }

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
