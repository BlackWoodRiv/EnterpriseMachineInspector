using System.Security;
using EMI.Abstractions;
using EMI.Domain;
using Microsoft.Win32;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed class WindowsSecurityPostureCollector : ICollector
{
    internal const string UacSettings = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
    internal const string SecureBootState = @"SYSTEM\CurrentControlSet\Control\SecureBoot\State";

    private readonly Func<bool> isSupported;
    private readonly Func<string, string, object?> readRegistry;

    public WindowsSecurityPostureCollector() : this(OperatingSystem.IsWindows, ReadRegistry)
    {
    }

    internal WindowsSecurityPostureCollector(Func<bool> isSupported, Func<string, string, object?> readRegistry)
    {
        this.isSupported = isSupported;
        this.readRegistry = readRegistry;
    }

    public CollectorDescriptor Descriptor { get; } = new("22", "Security posture");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!isSupported())
            return Task.FromResult(new Collection(RunStatus.NotSupported, "Live collection requires Windows.", []));

        var observations = new List<Observation>();
        Read("uac", "configuredEnableLua", UacSettings, "EnableLUA");
        Read("uac", "configuredPromptOnSecureDesktop", UacSettings, "PromptOnSecureDesktop");
        Read("uac", "administratorPromptBehaviorCode", UacSettings, "ConsentPromptBehaviorAdmin", isFlag: false);
        Read("secureBoot", "registryReportedEnabled", SecureBootState, "UEFISecureBootEnabled", evidenceType: "Observed");

        return Task.FromResult(new Collection(RunStatus.Partial,
            "Selected UAC settings and the Windows Secure Boot registry indicator. An absent indicator leaves firmware status unknown.",
            observations));

        void Read(string entity, string field, string path, string name, bool isFlag = true,
            string evidenceType = "Configured")
        {
            cancellationToken.ThrowIfCancellationRequested();
            object? value = null;
            string status;
            try
            {
                object? raw = readRegistry(path, name);
                value = raw switch
                {
                    int flag when isFlag && flag is 0 or 1 => flag == 1,
                    int code when !isFlag => unchecked((uint)code),
                    _ => null
                };
                status = value is not null ? "Present" : raw is null ? "Missing" : "Unresolved";
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
            {
                status = "NotAccessible";
            }

            observations.Add(new Observation(entity, field, value, $@"Registry:HKLM\{path}\{name}",
                DateTimeOffset.UtcNow, ValueStatus: status, EvidenceType: evidenceType,
                Classification: DataClassification.Restricted));
        }
    }

    private static object? ReadRegistry(string path, string name)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException();

        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = machine.OpenSubKey(path, writable: false);
        return key?.GetValue(name, defaultValue: null, RegistryValueOptions.DoNotExpandEnvironmentNames);
    }
}
