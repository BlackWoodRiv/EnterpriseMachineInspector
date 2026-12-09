using EMI.Application.Analysis;
using System.Runtime.InteropServices;
using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;

internal static class WindowsOsTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);
        var installTime = now.AddDays(-30);
        var runtime = new WindowsOsCollector.RuntimeSnapshot(new Version(10, 0, 26100), Architecture.X64,
            345_678, now, 2);
        var collector = new WindowsOsCollector(() => runtime, field => field switch
        {
            "ProductName" => "Registry product label",
            "InstallDate" => (int)installTime.ToUnixTimeSeconds(),
            "DisplayVersion" => null,
            "UBR" => "invalid revision",
            "EditionID" => throw new UnauthorizedAccessException(),
            _ => "fixture"
        });

        var result = await collector.CollectAsync(default);
        Observation Find(string field) => result.Observations.Single(item => item.Field == field);

        check(result.Status == RunStatus.Partial && Find("version").Value is "10.0.26100" &&
            Find("architecture").Value is "X64", "OS runtime facts survive incomplete registry coverage");
        check(Find("estimatedBootTimeUtc") is { Value: DateTimeOffset boot, EvidenceType: "Inferred" } &&
            boot == now.AddMilliseconds(-345_678) && Find("uptime") is { Value: 345_678L, Unit: "milliseconds" },
            "Boot estimate preserves the uptime unit and inference status");
        check(Find("registryReportedInstallTimeUtc") is { Value: DateTimeOffset installed, EvidenceType: "Configured" } install &&
            installed == installTime && install.Source.EndsWith(@"\InstallDate", StringComparison.Ordinal),
            "InstallDate converts to UTC with its registry provenance");
        check(Find("registryReportedInstallTimeScope") is
            { Value: "CurrentRegistryRecordOnly", ValueStatus: "Present", EvidenceType: "Inferred" } scope &&
            scope.Source == Find("registryReportedInstallTimeUtc").Source,
            "Install time scope identifies the current registry record without inferring an original installation or an upgrade");

        check(Find("ProductName") is { Value: "Registry product label", EvidenceType: "Configured" } &&
            Find("version").EvidenceType == "Observed", "Configured label stays separate from observed version");
        check(Find("EditionID") is { Value: null, ValueStatus: "NotAccessible" } &&
            Find("DisplayVersion") is { Value: null, ValueStatus: "Missing" } &&
            Find("UBR") is { Value: null, ValueStatus: "Unresolved" }, "Registry failure states remain distinct");

        check(Find("firmwareBootMode") is { Value: "UEFI", Source: "GetFirmwareType", ValueStatus: "Present" },
            "UEFI boot mode preserves its native source");

        foreach (var (native, mode, status) in new (uint?, string?, string)[]
        {
            (1, "BIOS", "Present"),
            (null, null, "NotAccessible"),
            (0, null, "Unresolved"),
            (99, null, "Unresolved")
        })
        {
            var firmware = new WindowsOsCollector(() => runtime with { FirmwareType = native }, _ => null);
            var firmwareResult = await firmware.CollectAsync(default);
            var observation = firmwareResult.Observations.Single(item => item.Field == "firmwareBootMode");
            check(Equals(observation.Value, mode) && observation.ValueStatus == status,
                $"Firmware type {native?.ToString() ?? "unreadable"} maps to {status}");
        }

        var zero = new WindowsOsCollector(() => runtime, _ => 0);
        var zeroResult = await zero.CollectAsync(default);
        check(zeroResult.Observations.Single(item => item.Field == "registryReportedInstallTimeUtc") is
            { Value: null, ValueStatus: "Unresolved" }, "A zero install timestamp does not become 1970");

        check(zeroResult.Observations.Single(item => item.Field == "registryReportedInstallTimeScope") is
            { Value: null, ValueStatus: "Unresolved" }, "Invalid install evidence does not get a scope label");
        foreach (bool deny in new[] { false, true })
        {
            var installResult = await new WindowsOsCollector(() => runtime, field =>
                field == "InstallDate" && deny ? throw new UnauthorizedAccessException() : null).CollectAsync(default);
            var expectedStatus = deny ? "NotAccessible" : "Missing";
            check(installResult.Observations.Single(item => item.Field == "registryReportedInstallTimeScope")
                is { Value: null } installScope && installScope.ValueStatus == expectedStatus,
                "Install scope preserves absent and denied source evidence");
        }

        foreach (var (build, revision, expectedBuild, expectedRevision, bucket) in
            new (object?, object?, int?, int?, string)[]
            {
                ("26100", 0, 26100, 0, "Complete"),
                ("26100", null, 26100, null, "RevisionUnavailable"),
                (null, 8, null, 8, "BuildUnavailable"),
                ("２６１００", -1, null, null, "BothUnavailable"),
                ("2147483648", "1", null, null, "BothUnavailable")
            })
        {
            var buildEvidence = await new WindowsOsCollector(() => runtime, field => field switch
                { "CurrentBuild" => build, "UBR" => revision, _ => null }).CollectAsync(default);
            Observation Read(string field) => buildEvidence.Observations.Single(item => item.Field == field);
            check(Equals(Read("registryBuildNumber").Value, expectedBuild) &&
                Equals(Read("UBR").Value, expectedRevision) &&
                Equals(Read("registryBuildRevisionCoverage").Value, bucket) &&
                ReferenceEquals(Read("CurrentBuild").Value, build) && Read("version").Value is "10.0.26100",
                "Registry build and revision have independent evidence; known zero revision and runtime version are preserved");
        }

        foreach (var (observed, declared, expected) in new (Version, object?, string?)[]
        {
            (new Version(10, 0, 26100), "26100", "Match"),
            (new Version(10, 0, 26100), "22631", "Different"),
            (new Version(10, 0, 26100), null, null),
            (new Version(10, 0, 26100), "bad", null),
            (new Version(10, 0), "26100", null)
        })
        {
            var comparison = await new WindowsOsCollector(() => runtime with { Version = observed },
                field => field == "CurrentBuild" ? declared : null).CollectAsync(default);
            var agreement = comparison.Observations.Single(item => item.Field == "registryRuntimeBuildAgreement");
            check(Equals(agreement.Value, expected) && agreement.ValueStatus == (expected is null ? "Unresolved" : "Present") &&
                agreement.EvidenceType == "Inferred" && agreement.Source.Contains("Environment.OSVersion.Version.Build") &&
                comparison.Observations.Single(item => item.Field == "version").Value is string reported && reported == observed.ToString(),
                "OS build comparison retains source evidence and never equates missing data with disagreement");
        }

        foreach (var (label, family, status) in new (object?, string?, string)[]
        {
            ("Client", "Client", "Present"), ("Server", "Server", "Present"),
            ("Server Core", "ServerCore", "Present"), ("Future installation", null, "Unresolved"),
            ("Server Core ", null, "Unresolved"), (36, null, "Unresolved"), (null, null, "Missing")
        })
        {
            var familyEvidence = await new WindowsOsCollector(() => runtime, field => field switch
                { "InstallationType" => label, "ProductName" => "Synthetic product label", _ => null }).CollectAsync(default);
            var familyField = familyEvidence.Observations.Single(item => item.Field == "registryDeclaredInstallationFamily");
            check(Equals(familyField.Value, family) && familyField.ValueStatus == status && familyField.EvidenceType == "Inferred" &&
                familyEvidence.Observations.Single(item => item.Field == "version").Value is "10.0.26100",
                "The configured allowlist is separate from product names, observed builds, and Windows release eligibility");
        }

        var cultural = await new WindowsOsCollector(() => runtime with
        {
            FormattingCulture = "fa-IR",
            ResourceCulture = "en-US"
        }, _ => null).CollectAsync(default);
        var scoped = cultural.Observations.Where(item => item.Entity == "os.runtime").ToDictionary(item => item.Field);
        check(scoped.Count == 2 &&
            scoped["formattingCulture"] is { Value: "fa-IR", Source: "CultureInfo.CurrentCulture.Name", ValueStatus: "Present" } &&
            scoped["resourceCulture"] is { Value: "en-US", Source: "CultureInfo.CurrentUICulture.Name", ValueStatus: "Present" },
            "Different current formatting and resource cultures retain scoped runtime provenance");
        var incompleteCulture = await new WindowsOsCollector(() => runtime with
        {
            FormattingCulture = "",
            ResourceCulture = "not-a/path"
        }, _ => null).CollectAsync(default);
        check(incompleteCulture.Observations.Single(item => item.Field == "formattingCulture") is
                { Value: "Invariant", ValueStatus: "Present" } &&
            incompleteCulture.Observations.Single(item => item.Field == "resourceCulture") is
                { Value: null, ValueStatus: "Unresolved" } &&
            Find("resourceCulture") is { Value: null, ValueStatus: "NotCollected" },
            "Invariant culture, invalid tags and a missing current-context observation are distinct");

        await CheckArchitectureAndInstallRecordsAsync(runtime, installTime, check);
        CheckPublishedLifecycle(check);

        var unsupported = new WindowsOsCollector(() => null, _ =>
            throw new InvalidOperationException("Unsupported platforms must not read the registry."));
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "02") is WindowsOsCollector,
            "The registered module uses the independent, Windows-guarded collector");

        using var cancellation = new CancellationTokenSource();
        int reads = 0;
        var cancellable = new WindowsOsCollector(() => runtime, _ =>
        {
            reads++;
            cancellation.Cancel();
            return null;
        });
        try
        {
            await cancellable.CollectAsync(cancellation.Token);
            check(false, "OS collection should honor cancellation between reads");
        }
        catch (OperationCanceledException)
        {
            check(reads == 1, "Cancellation prevents further OS registry reads");
        }
    }
    private static async Task CheckArchitectureAndInstallRecordsAsync(WindowsOsCollector.RuntimeSnapshot runtime,
        DateTimeOffset installTime, Action<bool, string> check)
    {
        foreach (var (architecture, expected) in new (Architecture?, string?)[]
        {
            (Architecture.X64, "Match"), (Architecture.Arm64, "Different"), (null, null)
        })
        {
            var result = await new WindowsOsCollector(() => runtime with
                { Architecture = Architecture.X64, NativeArchitecture = architecture }, _ => null).CollectAsync(default);
            var native = result.Observations.Single(item => item.Field == "nativeMachineArchitecture");
            var agreement = result.Observations.Single(item => item.Field == "nativeRuntimeArchitectureAgreement");
            check(Equals(native.Value, architecture?.ToString()) &&
                native.Source == "IsWow64Process2.pNativeMachine" &&
                Equals(agreement.Value, expected) &&
                agreement.ValueStatus == (expected is null ? "Unresolved" : "Present"),
                "The native machine architecture remains independent of the runtime source");
        }

        foreach (var (fileTime, expectedValue, status, expectedAgreement) in
            new (object?, DateTimeOffset?, string, string?)[]
            {
                (installTime.AddMilliseconds(200).ToFileTime(), installTime.AddMilliseconds(200), "Present", "Match"),
                (installTime.AddDays(1).ToFileTime(), installTime.AddDays(1), "Present", "Different"),
                (long.MaxValue, null, "Unresolved", null),
                (0L, null, "Unresolved", null),
                (null, null, "Missing", null)
            })
        {
            var result = await new WindowsOsCollector(() => runtime, field => field switch
            {
                "InstallDate" => (object)(int)installTime.ToUnixTimeSeconds(),
                "InstallTime" => fileTime,
                _ => null
            }).CollectAsync(default);
            Observation Read(string field) => result.Observations.Single(item => item.Field == field);
            check(Equals(Read("registryReportedInstallFileTimeUtc").Value, expectedValue) &&
                Read("registryReportedInstallFileTimeUtc").ValueStatus == status &&
                Read("registryReportedInstallTimeScope").Value is "CurrentRegistryRecordOnly" &&
                Equals(Read("registryInstallRecordAgreement").Value, expectedAgreement) &&
                Read("registryInstallRecordAgreement").ValueStatus == (expectedAgreement is null ? "Unresolved" : "Present"),
                "The installation registry records retain distinct values, precision and scope");
        }
    }

    private static void CheckPublishedLifecycle(Action<bool, string> check)
    {
        const WindowsClientChannel ga = WindowsClientChannel.GeneralAvailability;
        const WindowsClientEditionFamily home = WindowsClientEditionFamily.HomeOrPro;
        const WindowsClientEditionFamily enterprise = WindowsClientEditionFamily.EnterpriseOrEducation;
        var end = new DateOnly(2026, 10, 13);
        var homeOnEnd = WindowsClientLifecycle.AssessWindows11("24H2", 26100, home, ga, end);
        var homeAfter = WindowsClientLifecycle.AssessWindows11("24H2", 26100, home, ga, end.AddDays(1));
        var enterpriseAfter = WindowsClientLifecycle.AssessWindows11("24H2", 26100, enterprise, ga, end.AddDays(1));
        check(homeOnEnd.State == PublishedServicingState.WithinPublishedWindow &&
            homeAfter.State == PublishedServicingState.PastPublishedEnd &&
            enterpriseAfter.State == PublishedServicingState.WithinPublishedWindow &&
            enterpriseAfter.EndOfUpdates == new DateOnly(2027, 10, 12),
            "The same observed release can have different published servicing dates by approved edition family");
        var prior = WindowsClientLifecycle.AssessWindows11("25H2", 26200, enterprise, ga, new(2025, 9, 29));
        check(prior.State == PublishedServicingState.BeforeAvailability &&
            prior.AvailableFrom == new DateOnly(2025, 9, 30) &&
            prior.EndOfUpdates == new DateOnly(2028, 10, 10) && prior.SourceRevision == new DateOnly(2026, 9, 29),
            "Availability, end of updates and the offline source revision remain explicit");
        check(WindowsClientLifecycle.AssessWindows11("24H2", 26100, enterprise,
                WindowsClientChannel.LongTermServicing, end).State == PublishedServicingState.Unknown &&
            WindowsClientLifecycle.AssessWindows11("24H2", 26200, home, ga, end).State == PublishedServicingState.Unknown &&
            WindowsClientLifecycle.AssessWindows11("25H2", 26200, null, ga, end).State == PublishedServicingState.Unknown,
            "An unverified edition, conflicting build or different servicing channel cannot inherit a lifecycle date");
    }

}
