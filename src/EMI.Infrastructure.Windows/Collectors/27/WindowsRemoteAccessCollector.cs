using System.Net.NetworkInformation;
using System.Security;
using EMI.Abstractions;
using EMI.Domain;
using Microsoft.Win32;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed class WindowsRemoteAccessCollector : ICollector
{
    internal const string LocalSettings = @"SYSTEM\CurrentControlSet\Control\Terminal Server";
    internal const string LocalListener = LocalSettings + @"\WinStations\RDP-Tcp";
    internal const string PolicySettings = @"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";

    private static readonly Setting[] Settings =
    [
        new("rdp.local", "denyConnections", LocalSettings, "fDenyTSConnections"),
        new("rdp.local", "requireNetworkLevelAuthentication", LocalListener, "UserAuthentication"),
        new("rdp.local", "configuredPort", LocalListener, "PortNumber", IsPort: true),
        new("rdp.policy", "denyConnections", PolicySettings, "fDenyTSConnections"),
        new("rdp.policy", "requireNetworkLevelAuthentication", PolicySettings, "UserAuthentication")
    ];

    private readonly Func<bool> isSupported;
    private readonly Func<string, string, object?> readRegistry;
    private readonly Func<int, bool> isLocalTcpPortListening;

    public WindowsRemoteAccessCollector() : this(OperatingSystem.IsWindows, ReadRegistry, IsLocalTcpPortListening)
    {
    }

    internal WindowsRemoteAccessCollector(
        Func<bool> isSupported, Func<string, string, object?> readRegistry, Func<int, bool> isLocalTcpPortListening)
    {
        this.isSupported = isSupported;
        this.readRegistry = readRegistry;
        this.isLocalTcpPortListening = isLocalTcpPortListening;
    }

    public CollectorDescriptor Descriptor { get; } = new("27", "Remote access");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!isSupported())
            return Task.FromResult(new Collection(RunStatus.NotSupported, "Live collection requires Windows.", []));

        var observations = new List<Observation>();
        int? configuredPort = null;
        foreach (var setting in Settings)
        {
            cancellationToken.ThrowIfCancellationRequested();
            object? value = null;
            string status;
            try
            {
                object? raw = readRegistry(setting.Path, setting.ValueName);
                value = raw switch
                {
                    int number when setting.IsPort && number is >= 1 and <= 65535 => number,
                    int flag when !setting.IsPort && flag is 0 or 1 => flag == 1,
                    _ => null
                };
                status = value is not null ? "Present" : raw is null ? "Missing" : "Unresolved";
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
            {
                status = "NotAccessible";
            }

            if (setting.IsPort && value is int port)
                configuredPort = port;

            // Store local and policy values independently. Neither source proves a listener is reachable.
            observations.Add(new Observation(setting.Entity, setting.Field, value,
                $@"Registry:HKLM\{setting.Path}\{setting.ValueName}", DateTimeOffset.UtcNow, ValueStatus: status,
                EvidenceType: "Configured", Classification: DataClassification.Restricted));
        }

        cancellationToken.ThrowIfCancellationRequested();
        bool? listening = null;
        string listenerStatus = "Unresolved";
        if (configuredPort is { } knownPort)
        {
            try
            {
                listening = isLocalTcpPortListening(knownPort);
                listenerStatus = "Present";
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException or
                NetworkInformationException or NotSupportedException)
            {
                listenerStatus = "NotAccessible";
            }
        }
        cancellationToken.ThrowIfCancellationRequested();
        DateTimeOffset listenerSnapshot = DateTimeOffset.UtcNow;
        observations.Add(new("rdp.local", "configuredPortTcpListening", listening,
            "Local TCP listener snapshot; port match only", listenerSnapshot, ValueStatus: listenerStatus,
            EvidenceType: "Observed", Classification: DataClassification.Restricted));
        observations.Add(new("rdp.local", "remoteReachability", null,
            "Not tested; no connection attempted", listenerSnapshot, ValueStatus: "NotVerified",
            EvidenceType: "NotChecked", Classification: DataClassification.Restricted));

        return Task.FromResult(new Collection(RunStatus.Partial,
            "Local and policy configuration plus a same-port local TCP observation. No listener ownership or remote reachability claim. WinRM not assessed.",
            observations));
    }

    // Reads a local OS snapshot only. It never opens a socket or retains endpoint addresses.
    private static bool IsLocalTcpPortListening(int port) =>
        IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any(endpoint => endpoint.Port == port);

    private static object? ReadRegistry(string path, string name)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException();

        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = machine.OpenSubKey(path, writable: false);
        return key?.GetValue(name, defaultValue: null, RegistryValueOptions.DoNotExpandEnvironmentNames);
    }

    private sealed record Setting(string Entity, string Field, string Path, string ValueName, bool IsPort = false);
}
