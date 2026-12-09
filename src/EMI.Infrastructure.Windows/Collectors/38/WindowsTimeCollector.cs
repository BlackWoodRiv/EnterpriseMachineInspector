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

        var utc = clock.GetUtcNow().ToUniversalTime();
        TimeZoneInfo? zone = null;
        DateTimeOffset? local = null;
        bool? daylightSaving = null;
        string zoneStatus = "Present";
        try
        {
            zone = clock.LocalTimeZone;
            var converted = TimeZoneInfo.ConvertTime(utc, zone);
            // Conversion can clamp at the supported date boundaries. A clamped value is not the same instant.
            if (converted.ToUniversalTime() == utc && converted.Offset == zone.GetUtcOffset(utc))
            {
                daylightSaving = zone.IsDaylightSavingTime(utc);
                local = converted;
            }
        }
        catch (Exception ex) when (ex is TimeZoneNotFoundException or InvalidTimeZoneException or SecurityException)
        {
            zoneStatus = ex is SecurityException ? "NotAccessible" : "Unresolved";
        }
        var localStatus = local.HasValue ? "Present" : zoneStatus == "Present" ? "Unresolved" : zoneStatus;
        var observations = new List<Observation>
        {
            new("clock", "localTime", local, "TimeZoneInfo.ConvertTime", utc, ValueStatus: localStatus),
            new("clock", "utcTime", utc, "TimeProvider.GetUtcNow", utc),
            new("clock", "timeZone", zone?.Id, "TimeProvider.LocalTimeZone.Id", utc, ValueStatus: zoneStatus),
            new("clock", "utcOffset", local is DateTimeOffset localValue ? (long)localValue.Offset.TotalSeconds : null,
                "DateTimeOffset.Offset", utc, "seconds", localStatus),
            new("clock", "utcOffsetMinutes", local is DateTimeOffset withOffset
                ? withOffset.Offset.Ticks / TimeSpan.TicksPerMinute : null,
                "DateTimeOffset.Offset", utc, "minutes", localStatus, EvidenceType: "Inferred"),
            new("clock", "daylightSavingTimeActive", daylightSaving,
                "TimeZoneInfo.IsDaylightSavingTime", utc, ValueStatus: localStatus, EvidenceType: "Inferred")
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

        var coverage = new Dictionary<(string Scope, string Status), int>();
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

            var bucket = (setting.Entity, valueStatus);
            coverage[bucket] = coverage.GetValueOrDefault(bucket) + 1;
            observations.Add(new Observation(setting.Entity, setting.Field, value,
                $@"Registry:HKLM\{setting.Path}\{setting.Name}", clock.GetUtcNow(),
                setting.Unit, valueStatus, EvidenceType: "Configured"));
        }

        foreach (var scope in new[] { "windowsTime.local", "windowsTime.policy" })
        {
            cancellationToken.ThrowIfCancellationRequested();
            const string summarySource = "Windows Time registry setting coverage";
            foreach (var (suffix, status) in new (string, string)[]
                { ("Present", "Present"), ("Missing", "Missing"), ("NotAccessible", "NotAccessible"), ("Unresolved", "Unresolved") })
            {
                observations.Add(new Observation(scope + ".coverage", "settingCount" + suffix,
                    coverage.GetValueOrDefault((scope, status)), summarySource, utc, "count", EvidenceType: "Inferred"));
            }
        }

        return Task.FromResult(new Collection(RunStatus.Partial,
            "Local clock, current daylight-saving state derived from the time zone, and configured Windows Time settings only. Effective peer and last synchronization are unverified.",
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
