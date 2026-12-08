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

    public WindowsRemoteAccessCollector() : this(OperatingSystem.IsWindows, ReadRegistry)
    {
    }

    internal WindowsRemoteAccessCollector(Func<bool> isSupported, Func<string, string, object?> readRegistry)
    {
        this.isSupported = isSupported;
        this.readRegistry = readRegistry;
    }

    public CollectorDescriptor Descriptor { get; } = new("27", "Remote access");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!isSupported())
            return Task.FromResult(new Collection(RunStatus.NotSupported, "Live collection requires Windows.", []));

        var observations = new List<Observation>();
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

            // Store local and policy values independently. Neither source proves a listener is reachable.
            observations.Add(new Observation(setting.Entity, setting.Field, value,
                $@"Registry:HKLM\{setting.Path}\{setting.ValueName}", DateTimeOffset.UtcNow, ValueStatus: status,
                EvidenceType: "Configured", Classification: DataClassification.Restricted));
        }

        return Task.FromResult(new Collection(RunStatus.Partial,
            "Local Remote Desktop registry settings and Group Policy values. Listener state, reachability and WinRM are pending.",
            observations));
    }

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
