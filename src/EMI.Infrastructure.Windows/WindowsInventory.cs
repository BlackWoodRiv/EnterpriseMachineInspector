using System.Runtime.InteropServices;
using System.Security.Principal;
using EMI.Abstractions;
using EMI.Domain;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace EMI.Infrastructure.Windows;

public static partial class WindowsInventory
{
    private sealed class LocalCollector(
        string id, string name, Func<CancellationToken, Collection> read) : ICollector
    {
        public CollectorDescriptor Descriptor { get; } = new(id, name);

        public Task<Collection> CollectAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!OperatingSystem.IsWindows())
                return Task.FromResult(WindowsRequired());
            return Task.FromResult(read(cancellationToken));
        }
    }

    public static IReadOnlyList<ICollector> CreateCollectors() =>
    [
        new LocalCollector("01", "Execution context", _ => ExecutionContext()),
        new LocalCollector("02", "Operating system", _ => ReadOperatingSystem()),
        new LocalCollector("03", "Hardware", _ => Hardware()),
        new LocalCollector("04", "Storage", Storage),
        new LocalCollector("31", "Environment", _ => Runtime()),
        new LocalCollector("38", "Time synchronization", _ => Time())
    ];

    private static Collection WindowsRequired() =>
        new(RunStatus.NotSupported, "Live collection requires Windows.", []);

    private static Collection ExecutionContext()
    {
        if (!OperatingSystem.IsWindows())
            return WindowsRequired();

        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        bool hasElevation = GetTokenInformation(identity.AccessToken, 20, out int elevation, sizeof(int), out _);
        return new Collection(RunStatus.Partial, "Current process token only; capability probes are pending.",
        [
            Observed("process", "pid", Environment.ProcessId, "Environment.ProcessId"),
            Observed("process", "effectiveAdministrator", principal.IsInRole(WindowsBuiltInRole.Administrator),
                "WindowsPrincipal.IsInRole"),
            Observed("process", "isElevated", hasElevation ? elevation != 0 : null, "GetTokenInformation(TokenElevation)",
                valueStatus: hasElevation ? "Present" : "NotAccessible")
        ]);
    }

    private static Collection ReadOperatingSystem()
    {
        if (!OperatingSystem.IsWindows())
            return WindowsRequired();

        const string keyPath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        using var registry = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = registry.OpenSubKey(keyPath, writable: false);
        var observations = new List<Observation>
        {
            Observed("os", "version", Environment.OSVersion.Version.ToString(), "Environment.OSVersion"),
            Observed("os", "architecture", RuntimeInformation.OSArchitecture.ToString(), "RuntimeInformation.OSArchitecture"),
            Observed("os", "uptime", Environment.TickCount64, "Environment.TickCount64", "milliseconds")
        };
        foreach (var name in new[] { "EditionID", "DisplayVersion", "CurrentBuild", "UBR", "InstallationType" })
        {
            object? value = key?.GetValue(name);
            observations.Add(Observed("os", name, value, $@"Registry:HKLM\{keyPath}\{name}",
                valueStatus: value is null ? "Missing" : "Present") with { EvidenceType = "Configured" });
        }
        return new Collection(RunStatus.Partial, "Version, architecture, uptime and selected registry fields.", observations);
    }

    private static Collection Hardware()
    {
        var memory = new MemoryStatus { Length = (uint)Marshal.SizeOf<MemoryStatus>() };
        bool available = GlobalMemoryStatusEx(ref memory);
        return new Collection(RunStatus.Partial, "Process-visible logical CPUs and usable physical memory.",
        [
            Observed("cpu", "processVisibleLogicalProcessors", Environment.ProcessorCount,
                "Environment.ProcessorCount", "count"),
            Observed("memory", "usablePhysical", available ? memory.TotalPhysical : null, "GlobalMemoryStatusEx",
                "bytes", available ? "Present" : "NotAccessible"),
            Observed("memory", "availablePhysical", available ? memory.AvailablePhysical : null, "GlobalMemoryStatusEx",
                "bytes", available ? "Present" : "NotAccessible")
        ]);
    }

    private static Collection Storage(CancellationToken token)
    {
        var observations = new List<Observation>();
        foreach (var drive in DriveInfo.GetDrives())
        {
            token.ThrowIfCancellationRequested();
            if (drive.DriveType != DriveType.Fixed)
                continue;

            const string source = "System.IO.DriveInfo";
            try
            {
                observations.Add(Observed(drive.Name, "fileSystem", drive.DriveFormat, source));
                observations.Add(Observed(drive.Name, "capacity", drive.TotalSize, source, "bytes"));
                observations.Add(Observed(drive.Name, "free", drive.TotalFreeSpace, source, "bytes"));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                observations.Add(Observed(drive.Name, "volumeDetails", null, source,
                    valueStatus: "NotAccessible"));
            }
        }

        return new Collection(RunStatus.Partial, "Fixed drive letters only; disk topology and mount points are pending.",
            observations);
    }

    private static Collection Runtime() => new(RunStatus.Partial, "Current EMI runtime only.",
    [
        Observed("runtime", "framework", RuntimeInformation.FrameworkDescription, "RuntimeInformation.FrameworkDescription"),
        Observed("runtime", "processArchitecture", RuntimeInformation.ProcessArchitecture.ToString(),
            "RuntimeInformation.ProcessArchitecture")
    ]);

    private static Collection Time()
    {
        var local = DateTimeOffset.Now;
        return new Collection(RunStatus.Partial, "Local clock and timezone only; synchronization status is pending.",
        [
            Observed("clock", "localTime", local, "DateTimeOffset.Now"),
            Observed("clock", "utcTime", local.ToUniversalTime(), "DateTimeOffset.Now.ToUniversalTime"),
            Observed("clock", "timeZone", TimeZoneInfo.Local.Id, "TimeZoneInfo.Local.Id")
        ]);
    }

    private static Observation Observed(string entity, string field, object? value, string source,
        string? unit = null, string valueStatus = "Present") =>
        new(entity, field, value, source, DateTimeOffset.UtcNow, unit, valueStatus);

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

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetTokenInformation(
        SafeAccessTokenHandle token, int informationClass, out int information, int size, out int returnedSize);
}
