using System.Globalization;
using System.Runtime.InteropServices;
using System.Security;
using EMI.Abstractions;
using EMI.Domain;
using Microsoft.Win32;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed partial class WindowsOsCollector : ICollector
{
    internal const string VersionKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    private static readonly string[] RegistryFields =
        ["EditionID", "DisplayVersion", "CurrentBuild", "UBR", "InstallationType", "ProductName", "InstallDate", "InstallTime"];

    private readonly Func<RuntimeSnapshot?> readRuntime;
    private readonly Func<string, object?> readRegistry;

    public WindowsOsCollector() : this(ReadRuntime, ReadRegistry)
    {
    }

    internal WindowsOsCollector(Func<RuntimeSnapshot?> readRuntime, Func<string, object?> readRegistry)
    {
        this.readRuntime = readRuntime;
        this.readRegistry = readRegistry;
    }

    public CollectorDescriptor Descriptor { get; } = new("02", "Operating system");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var runtime = readRuntime();
        if (runtime is null)
            return Task.FromResult(new Collection(RunStatus.NotSupported, "Live collection requires Windows.", []));

        var firmwareMode = runtime.FirmwareType switch
        {
            1 => "BIOS",
            2 => "UEFI",
            _ => null
        };
        string firmwareStatus = runtime.FirmwareType switch
        {
            null => "NotAccessible",
            1 or 2 => "Present",
            _ => "Unresolved"
        };

        var observations = new List<Observation>
        {
            new("os", "version", runtime.Version.ToString(), "Environment.OSVersion", runtime.ObservedAtUtc),
            new("os", "architecture", runtime.Architecture.ToString(), "RuntimeInformation.OSArchitecture", runtime.ObservedAtUtc),
            new("os", "firmwareBootMode", firmwareMode, "GetFirmwareType", runtime.ObservedAtUtc,
                ValueStatus: firmwareStatus),
            new("os", "uptime", runtime.UptimeMilliseconds, "Environment.TickCount64", runtime.ObservedAtUtc, "milliseconds"),
            // Wall-clock adjustments and Windows startup behavior can affect this estimate.
            new("os", "estimatedBootTimeUtc", runtime.ObservedAtUtc.AddMilliseconds(-runtime.UptimeMilliseconds),
                "DateTimeOffset.UtcNow - Environment.TickCount64", runtime.ObservedAtUtc,
                EvidenceType: "Inferred", Confidence: "Medium")
        };

        // These are current execution-context culture settings, not system-wide defaults.
        AddCulture("formattingCulture", runtime.FormattingCulture, "CultureInfo.CurrentCulture.Name");
        AddCulture("resourceCulture", runtime.ResourceCulture, "CultureInfo.CurrentUICulture.Name");
        void AddCulture(string field, string? name, string source)
        {
            string? observed = name switch
            {
                "" => "Invariant",
                { Length: > 0 and <= 85 } tag when
                    tag.Split('-').All(part => part.Length > 0 && part.All(char.IsAsciiLetterOrDigit)) => tag,
                _ => null
            };
            observations.Add(new("os.runtime", field, observed, source, runtime.ObservedAtUtc,
                ValueStatus: observed is not null ? "Present" : name is null ? "NotCollected" : "Unresolved"));
        }

        int? parsedRegistryBuild = null;
        DateTimeOffset? registryInstallDate = null, registryInstallTime = null;
        bool registryBuildPresent = false, registryRevisionPresent = false;
        foreach (string field in RegistryFields)
        {
            cancellationToken.ThrowIfCancellationRequested();
            object? value = null;
            string status;
            try
            {
                object? raw = readRegistry(field);
                value = field switch
                {
                    "InstallDate" when raw is int seconds && seconds != 0 =>
                        DateTimeOffset.FromUnixTimeSeconds(unchecked((uint)seconds)),
                    "InstallTime" when raw is long ticks && ticks > 0 && ticks <= MaximumFileTime =>
                        new DateTimeOffset(DateTime.FromFileTimeUtc(ticks)),
                    "UBR" when raw is int revision && revision >= 0 => revision,
                    not ("InstallDate" or "InstallTime" or "UBR") when raw is string text => text,
                    _ => null
                };
                status = value is not null ? "Present" : raw is null ? "Missing" : "Unresolved";
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
            {
                status = "NotAccessible";
            }

            if (field == "CurrentBuild")
            {
                int buildNumber = 0;
                registryBuildPresent = value is string { Length: > 0 and <= 10 } build &&
                    build.All(char.IsAsciiDigit) &&
                    int.TryParse(build, NumberStyles.None, CultureInfo.InvariantCulture, out buildNumber) && buildNumber > 0;
                if (registryBuildPresent)
                    parsedRegistryBuild = buildNumber;
                observations.Add(new Observation("os", "registryBuildNumber",
                    registryBuildPresent ? buildNumber : null, $@"Registry:HKLM\{VersionKey}\CurrentBuild",
                    runtime.ObservedAtUtc, ValueStatus: registryBuildPresent ? "Present" :
                        status == "Present" ? "Unresolved" : status, EvidenceType: "Configured"));
            }
            else if (field == "UBR")
                registryRevisionPresent = status == "Present";
            else if (field == "InstallationType")
            {
                // Existing configured installation labels do not establish an edition, product generation, or support lifecycle.
                // https://learn.microsoft.com/en-us/previous-versions/windows/desktop/legacy/ee391629(v=vs.85)
                string? family = value switch
                {
                    "Client" => "Client",
                    "Server" => "Server",
                    "Server Core" => "ServerCore",
                    _ => null
                };
                observations.Add(new Observation("os", "registryDeclaredInstallationFamily", family,
                    $@"Registry:HKLM\{VersionKey}\{field}", runtime.ObservedAtUtc,
                    ValueStatus: family is not null ? "Present" : status == "Present" ? "Unresolved" : status,
                    EvidenceType: "Inferred"));
            }

            // Windows can update InstallDate during an upgrade. It describes the registry record.
            string observationField = field switch
            {
                "InstallDate" => "registryReportedInstallTimeUtc",
                "InstallTime" => "registryReportedInstallFileTimeUtc",
                _ => field
            };
            observations.Add(new Observation("os", observationField,
                value, $@"Registry:HKLM\{VersionKey}\{field}", DateTimeOffset.UtcNow, ValueStatus: status,
                EvidenceType: "Configured"));
            if (field == "InstallDate")
            {
                registryInstallDate = value as DateTimeOffset?;
                observations.Add(new Observation("os", "registryReportedInstallTimeScope",
                    value is DateTimeOffset ? "CurrentRegistryRecordOnly" : null,
                    $@"Registry:HKLM\{VersionKey}\{field}", runtime.ObservedAtUtc,
                    ValueStatus: status, EvidenceType: "Inferred"));
            }
            else if (field == "InstallTime")
                registryInstallTime = value as DateTimeOffset?;
        }

        string registryBuildCoverage = (registryBuildPresent, registryRevisionPresent) switch
        {
            (true, true) => "Complete",
            (true, false) => "RevisionUnavailable",
            (false, true) => "BuildUnavailable",
            _ => "BothUnavailable"
        };
        observations.Add(new Observation("os", "registryBuildRevisionCoverage", registryBuildCoverage,
            $@"Registry:HKLM\{VersionKey}\CurrentBuild and UBR", runtime.ObservedAtUtc, EvidenceType: "Inferred"));

        // A disagreement is evidence of differing sources, not proof either source is wrong.
        string? buildAgreement = parsedRegistryBuild is int configuredBuild && runtime.Version.Build > 0
            ? configuredBuild == runtime.Version.Build ? "Match" : "Different"
            : null;
        observations.Add(new Observation("os", "registryRuntimeBuildAgreement", buildAgreement,
            $@"Registry:HKLM\{VersionKey}\CurrentBuild and Environment.OSVersion.Version.Build",
            runtime.ObservedAtUtc, ValueStatus: buildAgreement is null ? "Unresolved" : "Present",
            EvidenceType: "Inferred"));

        string? installRecordAgreement = registryInstallDate is { } installDate && registryInstallTime is { } installTime
            ? installDate.ToUnixTimeSeconds() == installTime.ToUnixTimeSeconds() ? "Match" : "Different"
            : null;
        observations.Add(new Observation("os", "registryInstallRecordAgreement", installRecordAgreement,
            $@"Registry:HKLM\{VersionKey}\InstallDate and InstallTime", runtime.ObservedAtUtc,
            ValueStatus: installRecordAgreement is null ? "Unresolved" : "Present", EvidenceType: "Inferred"));

        observations.Add(new Observation("os", "nativeMachineArchitecture", runtime.NativeArchitecture?.ToString(),
            "IsWow64Process2.pNativeMachine", runtime.ObservedAtUtc,
            ValueStatus: runtime.NativeArchitecture is null ? "NotCollected" : "Present"));
        string? architectureAgreement = runtime.NativeArchitecture is { } nativeArchitecture
            ? nativeArchitecture == runtime.Architecture ? "Match" : "Different"
            : null;
        observations.Add(new Observation("os", "nativeRuntimeArchitectureAgreement", architectureAgreement,
            "IsWow64Process2.pNativeMachine and RuntimeInformation.OSArchitecture", runtime.ObservedAtUtc,
            ValueStatus: architectureAgreement is null ? "Unresolved" : "Present", EvidenceType: "Inferred"));

        return Task.FromResult(new Collection(RunStatus.Partial,
            "OS version, architecture, firmware boot mode, estimated boot time and selected registry metadata. The installer record may reflect an upgrade.",
            observations));
    }

    private static RuntimeSnapshot? ReadRuntime()
    {
        if (!OperatingSystem.IsWindows())
            return null;

        var now = DateTimeOffset.UtcNow;
        return new RuntimeSnapshot(Environment.OSVersion.Version, RuntimeInformation.OSArchitecture,
            Environment.TickCount64, now, GetFirmwareType(out uint firmwareType) ? firmwareType : null,
            CultureInfo.CurrentCulture.Name, CultureInfo.CurrentUICulture.Name, ReadNativeArchitecture());
    }

    private static readonly long MaximumFileTime = DateTimeOffset.MaxValue.ToFileTime();

    private static Architecture? ReadNativeArchitecture()
    {
        try
        {
            // The current-process pseudo handle requires no open or close operation.
            if (!IsWow64Process2(new IntPtr(-1), out _, out ushort machine))
                return null;
            return machine switch
            {
                0x014c => Architecture.X86,
                0x8664 => Architecture.X64,
                0x01c4 => Architecture.Arm,
                0xaa64 => Architecture.Arm64,
                _ => null
            };
        }
        catch (EntryPointNotFoundException)
        {
            return null;
        }
    }

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsWow64Process2(IntPtr process, out ushort processMachine, out ushort nativeMachine);

    private static object? ReadRegistry(string field)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException();
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = machine.OpenSubKey(VersionKey, writable: false);
        return key?.GetValue(field, defaultValue: null, RegistryValueOptions.DoNotExpandEnvironmentNames);
    }

    // Winbase.h GetFirmwareType reports the firmware mode Windows booted with.
    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetFirmwareType(out uint firmwareType);

    internal sealed record RuntimeSnapshot(
        Version Version, Architecture Architecture, long UptimeMilliseconds, DateTimeOffset ObservedAtUtc,
        uint? FirmwareType, string? FormattingCulture = null, string? ResourceCulture = null,
        Architecture? NativeArchitecture = null);
}
