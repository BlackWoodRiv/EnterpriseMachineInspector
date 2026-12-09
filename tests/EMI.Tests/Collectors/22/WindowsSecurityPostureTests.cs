using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;

using ProviderCoverage = EMI.Infrastructure.Windows.Collectors.WindowsSecurityPostureCollector.ProviderCoverage;
using ProviderFamily = EMI.Infrastructure.Windows.Collectors.WindowsSecurityPostureCollector.ProviderFamily;
using Provider = EMI.Infrastructure.Windows.Collectors.WindowsSecurityPostureCollector.ProviderEvidence;

internal static class WindowsSecurityPostureTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        var policy = new WindowsSecurityPostureCollector(() => true, (path, name) => (path, name) switch
        {
            (WindowsSecurityPostureCollector.UacSettings, "EnableLUA") => 0,
            (WindowsSecurityPostureCollector.UacSettings, "PromptOnSecureDesktop") => 1,
            (WindowsSecurityPostureCollector.UacSettings, "ConsentPromptBehaviorAdmin") => 99,
            (WindowsSecurityPostureCollector.SecureBootState, "UEFISecureBootEnabled") => 1,
            _ => null
        });

        var result = await policy.CollectAsync(default);
        static Observation Find(Collection collection, string field) =>
            collection.Observations.Single(item => item.Field == field);
        check(result.Status == RunStatus.Partial &&
            Find(result, "configuredEnableLua") is { Value: false, EvidenceType: "Configured" } &&
            Find(result, "configuredPromptOnSecureDesktop") is { Value: true },
            "UAC boolean DWORDs preserve explicit enabled and disabled settings");
        check(Find(result, "administratorPromptBehaviorCode").Value is 99u,
            "An unfamiliar prompt policy code is retained without assuming a meaning");
        check(Find(result, "registryReportedEnabled") is { Value: true, EvidenceType: "Observed" } boot &&
            boot.Source.EndsWith(@"SecureBoot\State\UEFISecureBootEnabled", StringComparison.Ordinal) &&
            result.Observations.All(item => item.Classification == DataClassification.Restricted),
            "Secure Boot evidence and all posture values preserve provenance and classification");

        var limited = new WindowsSecurityPostureCollector(() => true, (_, name) => name switch
        {
            "EnableLUA" => 2,
            "PromptOnSecureDesktop" => throw new UnauthorizedAccessException(),
            _ => null
        });
        var partial = await limited.CollectAsync(default);
        check(Find(partial, "configuredEnableLua").ValueStatus == "Unresolved" &&
            Find(partial, "configuredPromptOnSecureDesktop").ValueStatus == "NotAccessible" &&
            Find(partial, "registryReportedEnabled") is { Value: null, ValueStatus: "Missing" },
            "Malformed, denied and absent settings remain distinct from false");

        var capture = new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero);
        async Task<Collection> Sample(Provider evidence) =>
            await new WindowsSecurityPostureCollector(() => true, (_, _) => null, evidence).CollectAsync(default);
        var supplied = await Sample(new(ProviderFamily.Defender, ProviderCoverage.Observed, capture,
            false, new Version(1, 2, 3), capture.AddHours(-36).ToOffset(TimeSpan.FromHours(3))));
        check(Find(supplied, "providerReportedEnabled") is { Value: false, ValueStatus: "Present" } &&
            Find(supplied, "providerEngineVersion").Value is "1.2.3" &&
            Find(supplied, "providerSignatureAgeAtCapture") is
                { Value: 36.0, Unit: "hours", Classification: DataClassification.Restricted },
            "Reported state and normalized signature age are separate scoped evidence, not system-wide protection");
        var deniedProvider = await Sample(new(ProviderFamily.OtherSupported, ProviderCoverage.AccessDenied, capture));
        var futureSignature = await Sample(new(ProviderFamily.Defender, ProviderCoverage.Observed, capture,
            SignaturePublishedAt: capture.AddSeconds(1)));
        check(Find(deniedProvider, "providerReportedEnabled") is { Value: null, ValueStatus: "NotAccessible" } &&
            Find(futureSignature, "providerReportedEnabled") is { Value: null, ValueStatus: "Missing" } &&
            Find(futureSignature, "providerSignatureAgeAtCapture") is { Value: null, ValueStatus: "Unresolved" } &&
            result.Observations.All(item => item.Entity != "securityProvider.supplied"),
            "Unsupported, denied and missing evidence never become a disabled or fresh security provider");

        var unsupported = new WindowsSecurityPostureCollector(() => false, (_, _) =>
            throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "22") is WindowsSecurityPostureCollector,
            "Module 22 is independently registered and platform-guarded");
    }
}
