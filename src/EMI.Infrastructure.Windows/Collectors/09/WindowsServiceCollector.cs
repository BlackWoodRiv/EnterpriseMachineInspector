using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed partial class WindowsServiceCollector : ICollector
{
    private const int BufferSize = 256 * 1024;
    private const int MaximumConfigQueries = 256;
    private const int MaximumConfigBytes = 8192;
    private const uint QueryConfigAccess = 0x0001;
    private const uint AutomaticStart = 2;
    private const uint DelayedAutoStartInfo = 3;
    private const uint EnumerateServiceAccess = 0x0004;
    private const uint OwnProcess = 0x0010;
    private const uint SharedProcess = 0x0020;
    private const uint UserService = 0x0040;
    private const uint UserServiceInstance = 0x0080;
    private const uint InteractiveProcess = 0x0100;
    private const uint Win32Services = OwnProcess | SharedProcess;
    private const uint DriverServices = 0x000B;
    private const uint AllStates = 0x0003;
    private const int ErrorAccessDenied = 5;
    private const int ErrorMoreData = 234;
    private const int ErrorServiceDoesNotExist = 1060;
    private const string DelayedStartSource = "Service Control Manager:QueryServiceConfig2W(SERVICE_CONFIG_DELAYED_AUTO_START_INFO)";
    private const string ConfigSource = "Service Control Manager:QueryServiceConfigW";
    private const string Source = "Service Control Manager:EnumServicesStatusExW";

    private readonly Func<bool> isSupported;
    private readonly Func<CancellationToken, ServiceSnapshot> takeSnapshot;
    private readonly Func<bool?>? readElevation;

    public WindowsServiceCollector() : this(OperatingSystem.IsWindows, ReadLocalServices,
        WindowsExecutionContextCollector.ReadCurrentTokenElevation)
    {
    }

    internal WindowsServiceCollector(Func<bool> isSupported, Func<CancellationToken, ServiceSnapshot> takeSnapshot,
        Func<bool?>? readElevation = null)
    {
        this.isSupported = isSupported;
        this.takeSnapshot = takeSnapshot;
        this.readElevation = readElevation;
    }

    public CollectorDescriptor Descriptor { get; } = new("09", "Windows services");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!isSupported())
            return Task.FromResult(new Collection(RunStatus.NotSupported, "Live collection requires Windows.", []));

        bool? elevated = readElevation?.Invoke();
        cancellationToken.ThrowIfCancellationRequested();
        ServiceSnapshot snapshot;
        try
        {
            snapshot = takeSnapshot(cancellationToken);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            cancellationToken.ThrowIfCancellationRequested();
            bool denied = ex is UnauthorizedAccessException;
            var at = DateTimeOffset.UtcNow;
            return Task.FromResult(new Collection(denied ? RunStatus.AccessDenied : RunStatus.Failed,
                "No local SCM service list could be collected under the current token.",
                [AccessContext(elevated, at), new("scm:coverage", "enumerationOutcome",
                    denied ? "AccessDenied" : "ReadError", Source, at)],
                denied ? "ServiceEnumerationAccessDenied" : "ServiceEnumerationReadError"));
        }
        var observations = new List<Observation>
        {
            AccessContext(elevated, snapshot.ObservedAtUtc),
            new("scm:coverage", "enumerationOutcome", snapshot.Truncated ? "LimitReached" : "Completed",
                Source, snapshot.ObservedAtUtc)
        };
        var stateCounts = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var hostingCounts = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var hostingByPid = new Dictionary<uint, (int Shared, bool HasOtherOrUnknownType)>();
        var configurationByState = new Dictionary<string, (int Sampled, int Reported)>(StringComparer.Ordinal);
        int pidReported = 0, pidMissing = 0, pidNotApplicable = 0, pidUncertain = 0;
        int automaticCount = 0, delayedCount = 0, immediateCount = 0;
        foreach (var service in snapshot.Services.OrderBy(service => service.Name, StringComparer.OrdinalIgnoreCase))
        {
            cancellationToken.ThrowIfCancellationRequested();
            string? state = DescribeState(service.State);
            string stateKey = state ?? "Unresolved";
            stateCounts[stateKey] = stateCounts.GetValueOrDefault(stateKey) + 1;

            // SCM documents a valid PID in these four states. Transition and stopped PIDs may be stale.
            bool processIdExpected = service.State is >= 4 and <= 7;
            uint? processId = processIdExpected && service.ProcessId != 0 ? service.ProcessId : null;
            if (processId.HasValue) pidReported++;
            else if (processIdExpected) pidMissing++;
            else if (service.State == 1) pidNotApplicable++;
            else pidUncertain++;
            observations.Add(new Observation(service.Name, "displayName", service.DisplayName, Source, snapshot.ObservedAtUtc));
            observations.Add(new Observation(service.Name, "state", state, Source, snapshot.ObservedAtUtc,
                ValueStatus: state is null ? "Unresolved" : "Present"));
            observations.Add(new Observation(service.Name, "stateCode", service.State, Source, snapshot.ObservedAtUtc));
            observations.Add(ReadDeclaredOrigin(service, snapshot.ObservedAtUtc));
            string? hosting = DescribeProcessHosting(service.ServiceType);
            string hostingKey = hosting ?? "Unresolved";
            hostingCounts[hostingKey] = hostingCounts.GetValueOrDefault(hostingKey) + 1;
            if (processId is uint observedPid)
            {
                var sameProcess = hostingByPid.GetValueOrDefault(observedPid);
                hostingByPid[observedPid] = (sameProcess.Shared + (hosting == "SharedProcess" ? 1 : 0),
                    sameProcess.HasOtherOrUnknownType || hosting != "SharedProcess");
            }
            observations.Add(new Observation(service.Name, "processHosting", hosting, Source, snapshot.ObservedAtUtc,
                ValueStatus: hosting is null ? "Unresolved" : "Present"));
            observations.Add(new Observation(service.Name, "processId", processId, Source, snapshot.ObservedAtUtc,
                ValueStatus: processId.HasValue ? "Present" : service.State == 1 ? "NotApplicable" : "Unresolved"));

            var config = service.StartConfig;
            string? mode = config?.Code switch
            {
                0 => "Boot",
                1 => "System",
                2 => "Automatic",
                3 => "Manual",
                4 => "Disabled",
                _ => null
            };
            var readAt = config?.ObservedAtUtc ?? snapshot.ObservedAtUtc;
            string configStatus = config?.Status ?? "NotCollected";
            string coverageGroup = state switch { "Running" => "running", "Stopped" => "stopped", _ => "otherState" };
            var previous = configurationByState.GetValueOrDefault(coverageGroup);
            configurationByState[coverageGroup] = (previous.Sampled + 1,
                previous.Reported + (configStatus == "Present" && mode is not null ? 1 : 0));
            observations.Add(new Observation(service.Name, "startModeCode", config?.Code, ConfigSource, readAt,
                ValueStatus: configStatus, EvidenceType: "Configured"));
            observations.Add(new Observation(service.Name, "startMode", mode, ConfigSource, readAt,
                ValueStatus: mode is null && configStatus == "Present" ? "Unresolved" : configStatus,
                EvidenceType: "Configured"));
            string delayStatus = config?.Code switch
            {
                AutomaticStart => config.DelayStatus,
                <= 4 => "NotApplicable",
                null => configStatus,
                _ => "Unresolved"
            };
            if (config is { Status: "Present", Code: AutomaticStart })
            {
                automaticCount++;
                if (delayStatus == "Present" && config.DelayedAutomaticStart is bool delayed)
                {
                    if (delayed) delayedCount++;
                    else immediateCount++;
                }
            }
            observations.Add(new Observation(service.Name, "delayedAutomaticStart", config?.DelayedAutomaticStart,
                DelayedStartSource, readAt, ValueStatus: delayStatus, EvidenceType: "Configured"));
        }

        if (snapshot.ConfigLimited)
            observations.Add(new Observation("scm", "configurationLimitReached", true, ConfigSource, snapshot.ObservedAtUtc));

        observations.Add(new Observation("scm:coverage", "visibleServiceSampleTruncated", snapshot.Truncated,
            Source, snapshot.ObservedAtUtc, EvidenceType: "Inferred"));
        AddCoverageCount("sampledVisibleServices", snapshot.Services.Count);
        AddCoverageCount("processIdReported", pidReported);
        AddCoverageCount("processIdExpectedButMissing", pidMissing);
        AddCoverageCount("processIdNotApplicable", pidNotApplicable);
        AddCoverageCount("processIdStateUncertain", pidUncertain);
        foreach (var (state, count) in stateCounts)
            AddCoverageCount("state" + state, count);
        foreach (var hosting in new[] { "OwnProcess", "SharedProcess", "Unresolved" })
            AddCoverageCount("hosting" + hosting, hostingCounts.GetValueOrDefault(hosting));

        // A shared-host marker or one visible service is not enough to assign process resources.
        var corroboratedHosts = hostingByPid.Values.Where(group => group.Shared > 1 && !group.HasOtherOrUnknownType)
            .ToArray();
        int linkedSharedRows = corroboratedHosts.Sum(group => group.Shared);
        AddCoverageCount("sampledCorroboratedSharedHosts", corroboratedHosts.Length);
        AddCoverageCount("sampledServicesInCorroboratedSharedHosts", linkedSharedRows);
        AddCoverageCount("sampledSharedServicesWithoutCorroboratedHost",
            hostingCounts.GetValueOrDefault("SharedProcess") - linkedSharedRows);

        void AddCoverageCount(string field, int count) =>
            observations.Add(new Observation("scm:coverage", field, count, Source, snapshot.ObservedAtUtc, "count",
                EvidenceType: "Inferred"));

        foreach (string group in new[] { "running", "stopped", "otherState" })
        {
            var counts = configurationByState.GetValueOrDefault(group);
            string entity = "scm:configurationCoverage:" + group;
            foreach (var (field, count) in new (string, int)[]
                { ("sampledServices", counts.Sampled), ("startModeReported", counts.Reported),
                    ("startModeUnavailable", counts.Sampled - counts.Reported) })
                observations.Add(new Observation(entity, field, count, ConfigSource, snapshot.ObservedAtUtc, "count",
                    EvidenceType: "Inferred"));
        }

        foreach (var (field, count) in new (string, int)[]
            { ("configuredAutomaticServices", automaticCount), ("delayEnabled", delayedCount),
                ("delayDisabled", immediateCount), ("delayUnavailable", automaticCount - delayedCount - immediateCount) })
            observations.Add(new Observation("scm:delayedStartCoverage", field, count, DelayedStartSource,
                snapshot.ObservedAtUtc, "count", EvidenceType: "Inferred"));

        string coverage = snapshot.Truncated
            ? "The local SCM enumeration limit was reached. Start modes are read for a bounded set of visible services."
            : "Local Win32 service state, process hosting type, and bounded start mode coverage. Service dependency inventory is pending.";
        return Task.FromResult(new Collection(RunStatus.Partial, coverage, observations,
            snapshot.Truncated ? "ServiceEnumerationLimit" : snapshot.ConfigLimited ? "ServiceConfigurationLimit" : null));
    }

    private static Observation AccessContext(bool? elevated, DateTimeOffset at) =>
        new("scm:coverage", "enumerationTokenElevated", elevated, "Local token: GetTokenInformation(TokenElevation)", at,
            ValueStatus: elevated.HasValue ? "Present" : "Unresolved");

    internal static string? DescribeState(uint state) => state switch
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

    private static Observation ReadDeclaredOrigin(ServiceEntry service, DateTimeOffset timestamp)
    {
        const string noSource = "No scoped origin declaration was collected";
        // SCM's service name, PID, host type and startup configuration never establish origin.
        var (value, source, status) = service.Origin switch
        {
            { ReadState: OriginReadState.Declared, Origin: ServiceOrigin.WindowsComponent,
                Provenance: OriginProvenance.ScopedWindowsCatalog } =>
                ("WindowsComponent", "Supplied scoped Windows component catalog", "Present"),
            { ReadState: OriginReadState.Declared, Origin: ServiceOrigin.OtherPublisher,
                Provenance: OriginProvenance.ScopedPublisherRecord } =>
                ("OtherPublisher", "Supplied scoped publisher record", "Present"),
            { ReadState: OriginReadState.AccessDenied, Origin: null, Provenance: null } =>
                ((string?)null, noSource, "NotAccessible"),
            null or { ReadState: OriginReadState.NotCollected, Origin: null, Provenance: null } =>
                ((string?)null, noSource, "NotCollected"),
            _ => ((string?)null, noSource, "Unresolved")
        };
        return new(service.Name, "declaredServiceOrigin", value, source, timestamp, ValueStatus: status,
            EvidenceType: value is null ? "NotChecked" : "Configured");
    }

    private static string? DescribeProcessHosting(uint serviceType)
    {
        // SERVICE_STATUS_PROCESS.dwServiceType reports the host type, not a live PID or resource usage.
        // Match only the Win32, interactive Win32, and per-user template/instance forms explicitly.
        // Unknown modifiers, drivers and contradictory base types must never collapse to a known type.
        return serviceType switch
        {
            OwnProcess or (OwnProcess | InteractiveProcess) or (OwnProcess | UserService)
                or (OwnProcess | UserService | UserServiceInstance) => "OwnProcess",
            SharedProcess or (SharedProcess | InteractiveProcess) or (SharedProcess | UserService)
                or (SharedProcess | UserService | UserServiceInstance) => "SharedProcess",
            _ => null
        };
    }

    private static ServiceSnapshot ReadLocalServices(CancellationToken token) =>
        ReadLocalEntries(token, Win32Services, includeStartConfiguration: true);

    internal static ServiceSnapshot ReadLocalDrivers(CancellationToken token) =>
        ReadLocalEntries(token, DriverServices, includeStartConfiguration: false);

    private static ServiceSnapshot ReadLocalEntries(CancellationToken token, uint types, bool includeStartConfiguration)
    {
        IntPtr manager = OpenLocalManagerForEnumeration();

        try
        {
            IntPtr buffer = Marshal.AllocHGlobal(BufferSize);
            try
            {
                uint resume = 0;
                bool success = EnumServicesStatusEx(manager, 0, types, AllStates, buffer, BufferSize,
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
                            entry.State, entry.ProcessId, ServiceType: entry.ServiceType));
                    }
                }
                var ordered = services.OrderBy(service => service.Name, StringComparer.OrdinalIgnoreCase).ToArray();
                int configCount = includeStartConfiguration ? Math.Min(ordered.Length, MaximumConfigQueries) : 0;
                for (int i = 0; i < configCount; i++)
                {
                    token.ThrowIfCancellationRequested();
                    ordered[i] = ordered[i] with { StartConfig = QueryStartConfiguration(manager, ordered[i].Name) };
                }
                return new ServiceSnapshot(ordered, observedAt, error == ErrorMoreData,
                    ConfigLimited: includeStartConfiguration && ordered.Length > MaximumConfigQueries);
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

    private static unsafe StartConfiguration QueryStartConfiguration(IntPtr manager, string name)
    {
        var observedAt = DateTimeOffset.UtcNow;
        IntPtr service = OpenService(manager, name, QueryConfigAccess);
        if (service == IntPtr.Zero)
            return FailedConfiguration(Marshal.GetLastPInvokeError(), observedAt);

        Span<byte> buffer = stackalloc byte[MaximumConfigBytes];
        try
        {
            fixed (byte* pointer = buffer)
            {
                if (!QueryServiceConfig(service, pointer, MaximumConfigBytes, out _))
                    return FailedConfiguration(Marshal.GetLastPInvokeError(), observedAt);
            }

            // QUERY_SERVICE_CONFIGW begins with dwServiceType and dwStartType. No pointer fields are needed.
            uint startType = BinaryPrimitives.ReadUInt32LittleEndian(buffer[sizeof(uint)..]);
            if (startType != AutomaticStart)
                return new StartConfiguration(startType, "Present", observedAt);

            bool readDelay = QueryServiceConfig2(service, DelayedAutoStartInfo, out int delayed, sizeof(int), out _);
            return readDelay
                ? new StartConfiguration(startType, "Present", observedAt, delayed != 0, "Present")
                : new StartConfiguration(startType, "Present", observedAt,
                    DelayStatus: ConfigurationFailureStatus(Marshal.GetLastPInvokeError()));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
            CloseServiceHandle(service);
        }
    }

    private static StartConfiguration FailedConfiguration(int error, DateTimeOffset observedAt) =>
        new(null, ConfigurationFailureStatus(error), observedAt);

    private static string ConfigurationFailureStatus(int error) => error switch
        {
            ErrorAccessDenied => "NotAccessible",
            ErrorServiceDoesNotExist => "Missing",
            _ => "Unresolved"
        };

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

    [LibraryImport("advapi32.dll", EntryPoint = "OpenServiceW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial IntPtr OpenService(IntPtr manager, string name, uint access);

    [LibraryImport("advapi32.dll", EntryPoint = "QueryServiceConfigW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool QueryServiceConfig(IntPtr service, byte* buffer, uint size, out uint bytesNeeded);

    [LibraryImport("advapi32.dll", EntryPoint = "QueryServiceConfig2W", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool QueryServiceConfig2(IntPtr service, uint infoLevel, out int delayed,
        uint size, out uint bytesNeeded);

    [LibraryImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseServiceHandle(IntPtr manager);

    internal sealed record StartConfiguration(uint? Code, string Status, DateTimeOffset ObservedAtUtc,
        bool? DelayedAutomaticStart = null, string DelayStatus = "NotCollected");
    internal enum ServiceOrigin { WindowsComponent, OtherPublisher }
    internal enum OriginReadState { NotCollected, AccessDenied, Declared }
    internal enum OriginProvenance { ScopedWindowsCatalog, ScopedPublisherRecord }
    internal sealed record OriginEvidence(OriginReadState ReadState, ServiceOrigin? Origin = null,
        OriginProvenance? Provenance = null);
    internal sealed record ServiceEntry(string Name, string DisplayName, uint State, uint ProcessId,
        StartConfiguration? StartConfig = null, uint ServiceType = 0, OriginEvidence? Origin = null);
    internal sealed record ServiceSnapshot(IReadOnlyList<ServiceEntry> Services, DateTimeOffset ObservedAtUtc, bool Truncated,
        bool ConfigLimited = false);
}
