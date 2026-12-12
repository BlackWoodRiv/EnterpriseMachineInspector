using EMI.Application;
using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;
using EMI.Reporting;

using ProviderCoverage = EMI.Infrastructure.Windows.Collectors.WindowsSecurityPostureCollector.ProviderCoverage;
using ProviderFamily = EMI.Infrastructure.Windows.Collectors.WindowsSecurityPostureCollector.ProviderFamily;
using Provider = EMI.Infrastructure.Windows.Collectors.WindowsSecurityPostureCollector.ProviderEvidence;
using Platform = EMI.Infrastructure.Windows.Collectors.WindowsSecurityPostureCollector.PlatformSecurityEvidence;
using PlatformCoverage = EMI.Infrastructure.Windows.Collectors.WindowsSecurityPostureCollector.PlatformSecurityCoverage;
using Protection = EMI.Infrastructure.Windows.Collectors.WindowsSecurityPostureCollector.SystemVolumeProtection;

internal static class WindowsSecurityPostureTests
{
    private static async Task CheckApprovedPlatformAsync(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero);
        var clock = new PlatformFixtureClock(now);
        var baseline = new WindowsSecurityPostureCollector(() => true, (_, _) => null);
        int reads = 0;
        ApprovedPlatformPostureCollector.Sample Read(ApprovedPlatformPostureCollector.Channel channel, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            reads++;
            return channel switch
            {
                ApprovedPlatformPostureCollector.Channel.Defender => new("Observed", [true, "1.2.3.4", 2u]),
                ApprovedPlatformPostureCollector.Channel.Tpm => new("Observed", [true, true, false]),
                ApprovedPlatformPostureCollector.Channel.BitLocker => new("Observed", [1u, 1u]),
                ApprovedPlatformPostureCollector.Channel.Vbs => new("Observed", [2u]),
                ApprovedPlatformPostureCollector.Channel.DefenderPolicy => new("Observed", [0]),
                _ => new("NotCollected")
            };
        }

        var collector = new ApprovedPlatformPostureCollector(baseline, now, clock, Read);
        var report = await collector.CollectAsync(default);
        check(report.Observations.Any(r => r is { Field: "reportedAntivirusEnabled", Value: true }) &&
            report.Observations.Any(r => r is { Field: "reportedEngineVersion", Value: "1.2.3.4" }) &&
            report.Observations.Any(r => r is { Field: "reportedSignatureAgeDays", Value: 2u, Unit: "days" }),
            "The local provider reports independent bounded state, version and age");
        check(report.Observations.Any(r => r is { Field: "reportedTpmActivated", Value: false }) &&
            report.Observations.Any(r => r is { Field: "reportedOsVolumeProtection", Value: "OnReported" }) &&
            report.Observations.Any(r => r is { Field: "reportedVbsState", Value: "EnabledAndRunning" }),
            "Platform states retain distinct provider provenance");
        check(report.Observations.Any(r => r is { Field: "declaredRealtimeMonitoringRequired", Value: true, EvidenceType: "Configured" }) &&
            report.Observations.Any(r => r is { Field: "declaredVbsEnabled", Value: null, ValueStatus: "NotCollected" }) &&
            report.Observations.All(r => r.Classification == DataClassification.Restricted),
            "Policy declarations are separate and missing policy is not false");

        var denied = await new ApprovedPlatformPostureCollector(baseline, now, clock,
            (channel, token) => channel == ApprovedPlatformPostureCollector.Channel.Defender
                ? throw new UnauthorizedAccessException() : Read(channel, token)).CollectAsync(default);
        check(denied.Observations.Any(r => r is { Field: "reportedAntivirusEnabled", Value: null, ValueStatus: "NotAccessible" }) &&
            denied.Observations.Any(r => r is { Field: "reportedVbsState", Value: "EnabledAndRunning" }),
            "Denied provider does not erase independent platform evidence");

        var invalid = ApprovedPlatformPostureCollector.Project(ApprovedPlatformPostureCollector.Channel.Defender,
            new("Observed", [false, "bad", uint.MaxValue]), now);
        check(invalid.Any(r => r is { Field: "reportedAntivirusEnabled", Value: false }) &&
            invalid.Any(r => r is { Field: "reportedSignatureAgeDays", Value: null, ValueStatus: "Unresolved" }),
            "Invalid version and unknown age do not erase a valid flag");
        foreach (string state in new[] { "NoRecords", "NotSupported", "Ambiguous" })
        {
            var fields = ApprovedPlatformPostureCollector.Project(ApprovedPlatformPostureCollector.Channel.Vbs, new(state), now);
            check(fields.Any(r => r.Field == "reportedVbsState" && r.Value is null && r.ValueStatus == state),
                "Unavailable platform evidence does not imply a disabled feature");
        }

        var foreign = ApprovedPlatformPostureCollector.Project(ApprovedPlatformPostureCollector.Channel.Tpm,
            new("NotAccessible", [true, true, true]), now);
        check(foreign.Where(r => r.Field != "sourceCoverage").All(r => r.Value is null && r.ValueStatus == "InvalidEvidence"),
            "Contradictory status with values fails closed");
        int before = reads;
        clock.Utc = now.AddMinutes(2);
        var expired = await collector.CollectAsync(default);
        check(reads == before && expired.Observations.Count(r => r is { Field: "sourceCoverage", Value: "ApprovalExpired" }) == 6,
            "An expired approval never invokes optional providers");
    }

    private sealed class PlatformFixtureClock(DateTimeOffset utc) : TimeProvider
    {
        public DateTimeOffset Utc { get; set; } = utc;
        public override DateTimeOffset GetUtcNow() => Utc;
    }

    internal static async Task RunAsync(Action<bool, string> check)
    {
        await CheckApprovedPlatformAsync(check);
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
        var unavailableProvider = await Sample(new(ProviderFamily.Defender, ProviderCoverage.Unavailable, capture));
        var contradictory = await Sample(new(ProviderFamily.Defender, ProviderCoverage.Unsupported, capture,
            Enabled: false, EngineVersion: new Version(87, 65)));
        check(Find(deniedProvider, "providerEvidenceCoverage").Value is "AccessDenied" &&
            Find(unavailableProvider, "providerEvidenceCoverage").Value is "Unavailable" &&
            Find(contradictory, "providerEvidenceCoverage").Value is "InvalidEvidence" &&
            Find(contradictory, "providerEngineVersion") is { Value: null, ValueStatus: "Unresolved" },
            "Unavailable, denied and contradictory provider evidence never expose a provider value.");
        var unsupportedProvider = new WindowsSecurityPostureCollector(() => true,
            (_, name) => name == "EnableLUA" ? 1 : null,
            new(ProviderFamily.OtherSupported, ProviderCoverage.Unsupported, capture),
            new Platform(new(PlatformCoverage.Observed, capture, true),
                new(PlatformCoverage.Observed, capture, Protection.Suspended),
                new(PlatformCoverage.Observed, capture, false)));
        var scan = await new Scanner(new CollectorRegistry([unsupportedProvider]), TimeProvider.System)
            .ScanAsync("fixture-machine", "custom", [unsupportedProvider.Descriptor], default);
        var scoped = scan.Runs.Single().Result;
        check(Find(scoped, "providerEvidenceCoverage").Value is "Unsupported" &&
            Find(scoped, "providerReportedEnabled") is { Value: null, ValueStatus: "NotSupported" } &&
            Find(scoped, "configuredEnableLua") is { Value: true, ValueStatus: "Present" },
            "Unsupported provider evidence does not erase independent local policy observations.");
        check(Find(scoped, "reportedTpmAvailable") is { Value: true, ValueStatus: "Present" } &&
            Find(scoped, "reportedSystemVolumeBitLockerProtection") is { Value: "Suspended", ValueStatus: "Present" } &&
            Find(scoped, "reportedVbsRunning") is { Value: false, ValueStatus: "Present" } &&
            result.Observations.All(row => row.Entity != "securityPlatform.supplied"),
            "The supplied states remain independent, including explicitly suspended protection and a reported false flag.");
        var unavailablePlatform = await new WindowsSecurityPostureCollector(() => true, (_, _) => null,
            suppliedPlatformSecurity: new Platform(new(PlatformCoverage.AccessDenied, capture),
                new(PlatformCoverage.Unsupported, capture), new(PlatformCoverage.Unsupported, capture, false)))
            .CollectAsync(default);
        check(Find(unavailablePlatform, "reportedTpmAvailable") is { Value: null, ValueStatus: "NotAccessible" } &&
            Find(unavailablePlatform, "reportedSystemVolumeBitLockerProtection") is { Value: null, ValueStatus: "NotSupported" } &&
            Find(unavailablePlatform, "reportedVbsRunning") is { Value: null, ValueStatus: "InvalidEvidence" },
            "Denied, unsupported and contradictory platform observations cannot imply a disabled feature.");
        var folder = Directory.CreateTempSubdirectory("emi-supplied-security-provider-");
        try
        {
            ReportWriter.Write(scan, folder);
            var bundle = ReportValidator.LoadSnapshot(folder);
            string html = File.ReadAllText(Path.Combine(folder.FullName, "index.html"));
            string json = File.ReadAllText(Path.Combine(folder.FullName, "summary.json"));
            check(bundle is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("providerEvidenceCoverage", StringComparison.Ordinal) &&
                json.Contains("NotSupported", StringComparison.Ordinal) &&
                json.Contains("configuredEnableLua", StringComparison.Ordinal) &&
                html.Contains("reportedSystemVolumeBitLockerProtection", StringComparison.Ordinal) &&
                json.Contains("reportedTpmAvailable", StringComparison.Ordinal),
                "The standard restricted report keeps provider coverage separate from local policy.");
        }
        finally { folder.Delete(recursive: true); }
        var futureSignature = await Sample(new(ProviderFamily.Defender, ProviderCoverage.Observed, capture,
            SignaturePublishedAt: capture.AddSeconds(1)));
        check(Find(deniedProvider, "providerReportedEnabled") is { Value: null, ValueStatus: "NotAccessible" } &&
            Find(futureSignature, "providerReportedEnabled") is { Value: null, ValueStatus: "Missing" } &&
            Find(futureSignature, "providerSignatureAgeAtCapture") is { Value: null, ValueStatus: "Unresolved" } &&
            result.Observations.All(item => item.Entity != "securityProvider.supplied"),
            "Unsupported, denied and missing evidence never become a disabled or fresh security provider");

        var threshold = new Provider(ProviderFamily.Defender, ProviderCoverage.Observed, capture,
            SignaturePublishedAt: capture.AddHours(-24).ToOffset(TimeSpan.FromHours(2)),
            SignatureFreshnessMaximumAge: TimeSpan.FromHours(24));
        var atLimit = await Sample(threshold);
        var older = await Sample(threshold with { SignaturePublishedAt = capture.AddHours(-24).AddTicks(-1) });
        check(Find(atLimit, "providerSignaturePublishedAtUtc") is { Value: DateTimeOffset publication } &&
            publication == capture.AddHours(-24) && publication.Offset == TimeSpan.Zero &&
            Find(atLimit, "providerSignatureFreshnessAtCapture").Value is "WithinSuppliedLimit" &&
            Find(older, "providerSignatureFreshnessAtCapture").Value is "OlderThanSuppliedLimit",
            "The exact lifetime boundary is inclusive and the normalized publication date stays independent");
        check(Find(atLimit, "signatureFreshnessMaximumAge") is
                { Value: 24.0, Unit: "hours", EvidenceType: "Configured", Classification: DataClassification.Restricted } &&
            Find(supplied, "providerSignatureFreshnessAtCapture") is { Value: null, ValueStatus: "NotCollected" },
            "A caller-supplied threshold is explicit; a missing threshold cannot invent a freshness verdict");
        var badThreshold = await Sample(threshold with { SignatureFreshnessMaximumAge = TimeSpan.Zero });
        var futureWithThreshold = await Sample(threshold with { SignaturePublishedAt = capture.AddTicks(1) });
        check(Find(badThreshold, "providerSignatureAgeAtCapture").Value is 24.0 &&
            Find(badThreshold, "providerSignatureFreshnessAtCapture") is { Value: null, ValueStatus: "Unresolved" } &&
            Find(futureWithThreshold, "providerSignaturePublishedAtUtc") is { Value: null, ValueStatus: "Unresolved" } &&
            Find(deniedProvider, "providerSignatureFreshnessAtCapture") is { Value: null, ValueStatus: "NotAccessible" },
            "Invalid thresholds and future or denied dates never become current protection or stale-by-default");

        var unsupported = new WindowsSecurityPostureCollector(() => false, (_, _) =>
            throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "22") is WindowsSecurityPostureCollector,
            "Module 22 is independently registered and platform-guarded");
    }
}
