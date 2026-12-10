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
    private readonly ProviderEvidence? suppliedProvider;
    private readonly PlatformSecurityEvidence? suppliedPlatformSecurity;

    public WindowsSecurityPostureCollector() : this(OperatingSystem.IsWindows, ReadRegistry)
    {
    }

    internal WindowsSecurityPostureCollector(Func<bool> isSupported, Func<string, string, object?> readRegistry,
        ProviderEvidence? suppliedProvider = null, PlatformSecurityEvidence? suppliedPlatformSecurity = null)
    {
        this.isSupported = isSupported;
        this.readRegistry = readRegistry;
        this.suppliedProvider = suppliedProvider;
        this.suppliedPlatformSecurity = suppliedPlatformSecurity;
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

        if (suppliedProvider is { } provider)
        {
            cancellationToken.ThrowIfCancellationRequested();
            AddProviderEvidence(observations, provider);
        }

        string coverage = suppliedProvider is null
            ? "Selected UAC settings and the Windows Secure Boot registry indicator. An absent indicator leaves firmware status unknown."
            : "Selected UAC settings, the Secure Boot registry indicator and supplied scoped provider metadata. No remediation or provider query performed.";
        if (suppliedPlatformSecurity is { } platform)
        {
            cancellationToken.ThrowIfCancellationRequested();
            AddPlatformSecurityEvidence(observations, platform, DateTimeOffset.UtcNow);
            coverage += " Supplied TPM availability, system-volume BitLocker protection and VBS runtime state.";
        }
        return Task.FromResult(new Collection(RunStatus.Partial, coverage, observations));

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

    private static void AddPlatformSecurityEvidence(List<Observation> rows, PlatformSecurityEvidence evidence,
        DateTimeOffset assessedAt)
    {
        Add("reportedTpmAvailable", "Supplied TPM availability", evidence.TpmAvailable, value => value);
        Add("reportedSystemVolumeBitLockerProtection", "Supplied system-volume BitLocker protection", evidence.BitLocker,
            value => Enum.IsDefined(value) ? value.ToString() : null);
        Add("reportedVbsRunning", "Supplied VBS runtime state", evidence.VbsRunning, value => value);

        void Add<T>(string field, string source, PlatformSecurityFact<T>? fact, Func<T, object?> normalize) where T : struct
        {
            object? normalized = null;
            string status = fact switch
            {
                null => "NotCollected",
                _ when fact.CapturedAt == default || fact.CapturedAt > assessedAt => "InvalidEvidence",
                { Coverage: PlatformSecurityCoverage.Observed, Value: { } value }
                    when (normalized = normalize(value)) is not null => "Present",
                { Coverage: PlatformSecurityCoverage.AccessDenied, Value: null } => "NotAccessible",
                { Coverage: PlatformSecurityCoverage.Unsupported, Value: null } => "NotSupported",
                { Coverage: PlatformSecurityCoverage.Unavailable, Value: null } => "Unresolved",
                _ => "InvalidEvidence"
            };
            rows.Add(new("securityPlatform.supplied", field, normalized, source,
                normalized is null ? assessedAt : fact!.CapturedAt.ToUniversalTime(), ValueStatus: status,
                EvidenceType: normalized is null ? "NotChecked" : "Observed", Classification: DataClassification.Restricted));
        }
    }

    private static void AddProviderEvidence(List<Observation> output, ProviderEvidence provider)
    {
        const string entity = "securityProvider.supplied";
        const string source = "Supplied normalized local provider evidence";
        var at = provider.CapturedAt.ToUniversalTime();
        bool observed = provider.Coverage == ProviderCoverage.Observed && provider.CapturedAt != default &&
            Enum.IsDefined(provider.Family);
        var suppliedLimit = provider.SignatureFreshnessMaximumAge;
        var validLimit = suppliedLimit is { } limit && limit > TimeSpan.Zero ? suppliedLimit : null;
        Add("signatureFreshnessMaximumAge", validLimit?.TotalHours,
            validLimit.HasValue ? "Present" : suppliedLimit.HasValue ? "Unresolved" : "NotCollected", "hours", "Configured");
        bool hasProviderFields = provider.Enabled.HasValue || provider.EngineVersion is not null ||
            provider.SignaturePublishedAt.HasValue;
        var (coverage, valueStatus) = provider.Coverage switch
        {
            ProviderCoverage.Observed when observed => ("Observed", "Present"),
            ProviderCoverage.AccessDenied when !hasProviderFields => ("AccessDenied", "NotAccessible"),
            ProviderCoverage.Unsupported when !hasProviderFields => ("Unsupported", "NotSupported"),
            ProviderCoverage.Unavailable when !hasProviderFields => ("Unavailable", "Unresolved"),
            _ => ("InvalidEvidence", "Unresolved")
        };
        Add("providerEvidenceCoverage", coverage, "Present", evidenceType: "Inferred");
        if (!observed)
        {
            Add("providerFamily", null, valueStatus);
            Add("providerReportedEnabled", null, valueStatus);
            Add("providerEngineVersion", null, valueStatus);
            Add("providerSignaturePublishedAtUtc", null, valueStatus);
            Add("providerSignatureAgeAtCapture", null, valueStatus, "hours");
            Add("providerSignatureFreshnessAtCapture", null, valueStatus);
            return;
        }
        Add("providerFamily", provider.Family.ToString(), "Present");
        Add("providerReportedEnabled", provider.Enabled, provider.Enabled.HasValue ? "Present" : "Missing");
        Add("providerEngineVersion", provider.EngineVersion?.ToString(), provider.EngineVersion is null ? "Missing" : "Present");
        DateTimeOffset? publishedAt = provider.SignaturePublishedAt is { } published && published != default &&
            published <= provider.CapturedAt ? published.ToUniversalTime() : null;
        var age = publishedAt is { } instant ? provider.CapturedAt - instant : (TimeSpan?)null;
        string publicationStatus = age.HasValue ? "Present" : provider.SignaturePublishedAt.HasValue ? "Unresolved" : "Missing";
        Add("providerSignaturePublishedAtUtc", publishedAt, publicationStatus);
        Add("providerSignatureAgeAtCapture", age?.TotalHours, publicationStatus, "hours");

        string? freshness = age is { } knownAge && validLimit is { } maximum
            ? knownAge <= maximum ? "WithinSuppliedLimit" : "OlderThanSuppliedLimit"
            : null;
        Add("providerSignatureFreshnessAtCapture", freshness, freshness is not null ? "Present" :
            age is null ? publicationStatus : suppliedLimit.HasValue ? "Unresolved" : "NotCollected");

        void Add(string field, object? value, string status, string? unit = null, string evidenceType = "Observed") =>
            output.Add(new(entity, field, value, source, at, unit, status, evidenceType, Classification: DataClassification.Restricted));
    }

    internal enum ProviderCoverage { Unavailable, AccessDenied, Observed, Unsupported }
    internal enum PlatformSecurityCoverage { Unavailable, AccessDenied, Unsupported, Observed }
    internal enum SystemVolumeProtection { On, Off, Suspended }
    internal sealed record PlatformSecurityFact<T>(PlatformSecurityCoverage Coverage, DateTimeOffset CapturedAt,
        T? Value = null) where T : struct;
    internal sealed record PlatformSecurityEvidence(PlatformSecurityFact<bool>? TpmAvailable = null,
        PlatformSecurityFact<SystemVolumeProtection>? BitLocker = null, PlatformSecurityFact<bool>? VbsRunning = null);
    internal enum ProviderFamily { Defender, OtherSupported }
    internal sealed record ProviderEvidence(ProviderFamily Family, ProviderCoverage Coverage, DateTimeOffset CapturedAt,
        bool? Enabled = null, Version? EngineVersion = null, DateTimeOffset? SignaturePublishedAt = null,
        TimeSpan? SignatureFreshnessMaximumAge = null);

    private static object? ReadRegistry(string path, string name)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException();

        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = machine.OpenSubKey(path, writable: false);
        return key?.GetValue(name, defaultValue: null, RegistryValueOptions.DoNotExpandEnvironmentNames);
    }
}
