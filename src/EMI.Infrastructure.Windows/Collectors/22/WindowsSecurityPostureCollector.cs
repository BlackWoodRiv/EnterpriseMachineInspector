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

    public WindowsSecurityPostureCollector() : this(OperatingSystem.IsWindows, ReadRegistry)
    {
    }

    internal WindowsSecurityPostureCollector(Func<bool> isSupported, Func<string, string, object?> readRegistry,
        ProviderEvidence? suppliedProvider = null)
    {
        this.isSupported = isSupported;
        this.readRegistry = readRegistry;
        this.suppliedProvider = suppliedProvider;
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

        return Task.FromResult(new Collection(RunStatus.Partial, suppliedProvider is null
            ? "Selected UAC settings and the Windows Secure Boot registry indicator. An absent indicator leaves firmware status unknown."
            : "Selected UAC settings, the Secure Boot registry indicator and supplied scoped provider metadata. No remediation or provider query performed.",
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
