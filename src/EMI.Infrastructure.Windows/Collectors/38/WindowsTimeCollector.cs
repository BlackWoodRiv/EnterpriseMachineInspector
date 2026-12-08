using System.Runtime.CompilerServices;
using System.Security;
using EMI.Abstractions;
using EMI.Domain;
using Microsoft.Win32;

[assembly: InternalsVisibleTo("EMI.Tests")]

namespace EMI.Infrastructure.Windows.Collectors;

public sealed class WindowsTimeCollector : ICollector
{
    internal const string LocalPath = @"SYSTEM\CurrentControlSet\Services\W32Time";
    internal const string PolicyPath = @"SOFTWARE\Policies\Microsoft\W32Time\TimeProviders\NtpClient";

    private readonly TimeProvider clock;
    private readonly Func<string, string, object?> readSetting;
    private readonly Func<bool> isSupported;

    public WindowsTimeCollector() : this(TimeProvider.System, ReadRegistrySetting, OperatingSystem.IsWindows)
    {
    }

    internal WindowsTimeCollector(
        TimeProvider clock, Func<string, string, object?> readSetting, Func<bool> isSupported)
    {
        this.clock = clock;
        this.readSetting = readSetting;
        this.isSupported = isSupported;
    }

    public CollectorDescriptor Descriptor { get; } = new("38", "Time synchronization");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!isSupported())
            return Task.FromResult(new Collection(RunStatus.NotSupported, "Live collection requires Windows.", []));

        var local = clock.GetLocalNow();
        var observations = new List<Observation>
        {
            new("clock", "localTime", local, "TimeProvider.GetLocalNow", local.ToUniversalTime()),
            new("clock", "utcTime", local.ToUniversalTime(), "TimeProvider.GetLocalNow.ToUniversalTime", local.ToUniversalTime()),
            new("clock", "timeZone", clock.LocalTimeZone.Id, "TimeProvider.LocalTimeZone.Id", local.ToUniversalTime()),
            new("clock", "utcOffset", (long)local.Offset.TotalSeconds, "DateTimeOffset.Offset", local.ToUniversalTime(), "seconds")
        };

        // Keep policy and service settings separate. Registry values do not prove which peer is in use.
        var settings = new (string Entity, string Path, string Name, string Field, bool IsDword, string? Unit)[]
        {
            ("windowsTime.local", LocalPath + @"\Parameters", "Type", "syncMode", false, null),
            ("windowsTime.local", LocalPath + @"\Parameters", "NtpServer", "configuredPeers", false, null),
            ("windowsTime.local", LocalPath + @"\TimeProviders\NtpClient", "Enabled", "ntpClientEnabled", true, null),
            ("windowsTime.local", LocalPath + @"\TimeProviders\NtpClient", "SpecialPollInterval", "specialPollInterval", true, "seconds"),
            ("windowsTime.policy", PolicyPath, "Type", "syncMode", false, null),
            ("windowsTime.policy", PolicyPath, "NtpServer", "configuredPeers", false, null),
            ("windowsTime.policy", PolicyPath, "SpecialPollInterval", "specialPollInterval", true, "seconds")
        };

        foreach (var setting in settings)
        {
            cancellationToken.ThrowIfCancellationRequested();
            object? value = null;
            string valueStatus;
            try
            {
                object? raw = readSetting(setting.Path, setting.Name);
                value = raw switch
                {
                    int dword when setting.IsDword => unchecked((uint)dword),
                    string text when !setting.IsDword => text,
                    _ => null
                };
                valueStatus = value is not null ? "Present" : raw is null ? "Missing" : "Unresolved";
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
            {
                valueStatus = "NotAccessible";
            }

            observations.Add(new Observation(setting.Entity, setting.Field, value,
                $@"Registry:HKLM\{setting.Path}\{setting.Name}", clock.GetUtcNow(),
                setting.Unit, valueStatus, EvidenceType: "Configured"));
        }

        return Task.FromResult(new Collection(RunStatus.Partial,
            "Local clock and configured Windows Time settings only. Effective peer and last synchronization are unverified.",
            observations));
    }

    private static object? ReadRegistrySetting(string path, string name)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException();
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = machine.OpenSubKey(path, writable: false);
        return key?.GetValue(name, defaultValue: null, RegistryValueOptions.DoNotExpandEnvironmentNames);
    }
}
