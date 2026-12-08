using System.Runtime.InteropServices;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed partial class WindowsServiceCollector : ICollector
{
    private const int BufferSize = 256 * 1024;
    private const uint EnumerateServiceAccess = 0x0004;
    private const uint Win32Services = 0x0030;
    private const uint AllStates = 0x0003;
    private const int ErrorAccessDenied = 5;
    private const int ErrorMoreData = 234;
    private const string Source = "Service Control Manager:EnumServicesStatusExW";

    private readonly Func<bool> isSupported;
    private readonly Func<CancellationToken, ServiceSnapshot> takeSnapshot;

    public WindowsServiceCollector() : this(OperatingSystem.IsWindows, ReadLocalServices)
    {
    }

    internal WindowsServiceCollector(Func<bool> isSupported, Func<CancellationToken, ServiceSnapshot> takeSnapshot)
    {
        this.isSupported = isSupported;
        this.takeSnapshot = takeSnapshot;
    }

    public CollectorDescriptor Descriptor { get; } = new("09", "Windows services");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!isSupported())
            return Task.FromResult(new Collection(RunStatus.NotSupported, "Live collection requires Windows.", []));

        var snapshot = takeSnapshot(cancellationToken);
        var observations = new List<Observation>();
        foreach (var service in snapshot.Services.OrderBy(service => service.Name, StringComparer.OrdinalIgnoreCase))
        {
            cancellationToken.ThrowIfCancellationRequested();
            string? state = service.State switch
            {
                1 => "Stopped",
                2 => "StartPending",
                3 => "StopPending",
                4 => "Running",
                5 => "ContinuePending",
                6 => "PausePending",
                7 => "Paused",
                _ => null
            };

            // SCM documents a valid PID in these four states. Transition and stopped PIDs may be stale.
            uint? processId = service.State is >= 4 and <= 7 && service.ProcessId != 0 ? service.ProcessId : null;
            observations.Add(new Observation(service.Name, "displayName", service.DisplayName, Source, snapshot.ObservedAtUtc));
            observations.Add(new Observation(service.Name, "state", state, Source, snapshot.ObservedAtUtc,
                ValueStatus: state is null ? "Unresolved" : "Present"));
            observations.Add(new Observation(service.Name, "stateCode", service.State, Source, snapshot.ObservedAtUtc));
            observations.Add(new Observation(service.Name, "processId", processId, Source, snapshot.ObservedAtUtc,
                ValueStatus: processId.HasValue ? "Present" : service.State == 1 ? "NotApplicable" : "Unresolved"));
        }

        string coverage = snapshot.Truncated
            ? "The local SCM buffer limit was reached. Configuration and drivers were excluded."
            : "Local Win32 services visible to this process. Configuration and drivers were excluded.";
        return Task.FromResult(new Collection(RunStatus.Partial, coverage, observations,
            snapshot.Truncated ? "ServiceEnumerationLimit" : null));
    }

    private static ServiceSnapshot ReadLocalServices(CancellationToken token)
    {
        IntPtr manager = OpenLocalManagerForEnumeration();

        try
        {
            IntPtr buffer = Marshal.AllocHGlobal(BufferSize);
            try
            {
                uint resume = 0;
                bool success = EnumServicesStatusEx(manager, 0, Win32Services, AllStates, buffer, BufferSize,
                    out _, out uint count, ref resume, null);
                int error = success ? 0 : Marshal.GetLastPInvokeError();
                if (error is not (0 or ErrorMoreData))
                    throw EnumerationError(error);

                var observedAt = DateTimeOffset.UtcNow;
                var services = new List<ServiceEntry>();
                int stride = Marshal.SizeOf<NativeServiceEntry>();
                if (count > BufferSize / stride)
                    throw new IOException("Unexpected service enumeration size.");

                for (int i = 0; i < count; i++)
                {
                    token.ThrowIfCancellationRequested();
                    var entry = Marshal.PtrToStructure<NativeServiceEntry>(IntPtr.Add(buffer, i * stride));
                    string? name = Marshal.PtrToStringUni(entry.Name);
                    if (!string.IsNullOrEmpty(name))
                    {
                        services.Add(new ServiceEntry(name, Marshal.PtrToStringUni(entry.DisplayName) ?? string.Empty,
                            entry.State, entry.ProcessId));
                    }
                }
                return new ServiceSnapshot(services, observedAt, error == ErrorMoreData);
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        finally
        {
            CloseServiceHandle(manager);
        }
    }

    internal static bool ProbeEnumerationAccess()
    {
        IntPtr manager = OpenLocalManagerForEnumeration();
        CloseServiceHandle(manager);
        return true;
    }

    private static IntPtr OpenLocalManagerForEnumeration()
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException();

        // Null machine and database select the active service database on the local machine.
        IntPtr manager = OpenSCManager(null, null, EnumerateServiceAccess);
        if (manager == IntPtr.Zero)
            throw EnumerationError(Marshal.GetLastPInvokeError());

        return manager;
    }

    private static Exception EnumerationError(int error)
    {
        if (error == ErrorAccessDenied)
            return new UnauthorizedAccessException("SCM enumeration access was denied.");
        return new IOException("SCM enumeration failed.");
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeServiceEntry
    {
        public IntPtr Name;
        public IntPtr DisplayName;

        // SERVICE_STATUS_PROCESS follows the two name pointers in ENUM_SERVICE_STATUS_PROCESSW.
        public uint ServiceType;
        public uint State;
        public uint ControlsAccepted;
        public uint Win32ExitCode;
        public uint ServiceSpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
        public uint ProcessId;
        public uint ServiceFlags;
    }

    [LibraryImport("advapi32.dll", EntryPoint = "OpenSCManagerW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial IntPtr OpenSCManager(string? machineName, string? database, uint access);

    [LibraryImport("advapi32.dll", EntryPoint = "EnumServicesStatusExW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EnumServicesStatusEx(IntPtr manager, uint infoLevel, uint serviceType, uint serviceState,
        IntPtr buffer, uint size, out uint bytesNeeded, out uint count, ref uint resume, string? groupName);

    [LibraryImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseServiceHandle(IntPtr manager);

    internal sealed record ServiceEntry(string Name, string DisplayName, uint State, uint ProcessId);
    internal sealed record ServiceSnapshot(IReadOnlyList<ServiceEntry> Services, DateTimeOffset ObservedAtUtc, bool Truncated);
}
