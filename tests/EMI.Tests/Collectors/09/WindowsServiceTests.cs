using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;
using Configuration = EMI.Infrastructure.Windows.Collectors.WindowsServiceCollector.StartConfiguration;
using Entry = EMI.Infrastructure.Windows.Collectors.WindowsServiceCollector.ServiceEntry;
using Snapshot = EMI.Infrastructure.Windows.Collectors.WindowsServiceCollector.ServiceSnapshot;
using OriginEvidence = EMI.Infrastructure.Windows.Collectors.WindowsServiceCollector.OriginEvidence;
using OriginReadState = EMI.Infrastructure.Windows.Collectors.WindowsServiceCollector.OriginReadState;
using OriginProvenance = EMI.Infrastructure.Windows.Collectors.WindowsServiceCollector.OriginProvenance;
using ServiceOrigin = EMI.Infrastructure.Windows.Collectors.WindowsServiceCollector.ServiceOrigin;

internal static class WindowsServiceTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        var time = new DateTimeOffset(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);
        var collector = new WindowsServiceCollector(() => true, _ => new Snapshot(
        [
            new Entry("running", "Running Fixture", 4, 321, new Configuration(2, "Present", time, true, "Present")),
            new Entry("stopped", "Stopped Fixture", 1, 123, new Configuration(null, "NotAccessible", time)),
            new Entry("plain-auto", "Plain Automatic Fixture", 1, 0, new Configuration(2, "Present", time, false, "Present")),
            new Entry("manual", "Manual Fixture", 1, 0, new Configuration(3, "Present", time)),
            new Entry("pending", "Pending Fixture", 2, 654),
            new Entry("future", "Unknown Fixture", 99, 0, new Configuration(91, "Present", time))
        ], time, true, ConfigLimited: true));
        var result = await collector.CollectAsync(default);
        Observation Find(string name, string field) =>
            result.Observations.Single(item => item.Entity == name && item.Field == field);

        var originResults = await new WindowsServiceCollector(() => true, _ => new Snapshot([
            new Entry("windows-like", "Looks like Windows", 4, 321, ServiceType: 0x20),
            new Entry("catalogued", "Catalogued fixture", 4, 321, Origin: new OriginEvidence(
                OriginReadState.Declared, ServiceOrigin.WindowsComponent, OriginProvenance.ScopedWindowsCatalog)),
            new Entry("declared-other", "Other fixture", 1, 0, Origin: new OriginEvidence(
                OriginReadState.Declared, ServiceOrigin.OtherPublisher, OriginProvenance.ScopedPublisherRecord)),
            new Entry("denied-origin", "Denied fixture", 1, 0, Origin: new OriginEvidence(OriginReadState.AccessDenied)),
            new Entry("impossible-origin", "Contradictory fixture", 4, 321, Origin: new OriginEvidence(
                OriginReadState.Declared, ServiceOrigin.WindowsComponent, OriginProvenance.ScopedPublisherRecord))
        ], time, false)).CollectAsync(default);
        Observation Origin(string entity) => originResults.Observations.Single(item =>
            item.Entity == entity && item.Field == "declaredServiceOrigin");

        check(Origin("catalogued") is { Value: "WindowsComponent", EvidenceType: "Configured",
                Source: "Supplied scoped Windows component catalog" } &&
            Origin("declared-other") is { Value: "OtherPublisher", ValueStatus: "Present" },
            "Explicit provider provenance yields a declared origin, not verified trust");
        check(Origin("windows-like") is { Value: null, ValueStatus: "NotCollected" } &&
            Origin("denied-origin") is { Value: null, ValueStatus: "NotAccessible" } &&
            Origin("impossible-origin") is { Value: null, ValueStatus: "Unresolved" },
            "Name, shared PID and incompatible provenance do not invent a built-in or third-party origin");

        check(result.Status == RunStatus.Partial && result.ErrorCode == "ServiceEnumerationLimit" &&
            result.Observations.All(item => item.ObservedAtUtc == time),
            "Truncated SCM data remains usable and shares its snapshot timestamp");
        check(Find("running", "processId") is { Value: 321u, ValueStatus: "Present" } &&
            Find("running", "state").Value is "Running", "Running services retain a valid PID");
        check(Find("pending", "processId") is { Value: null, ValueStatus: "Unresolved" } &&
            Find("stopped", "processId") is { Value: null, ValueStatus: "NotApplicable" },
            "Transition and stopped states do not expose stale PIDs");
        check(Find("future", "stateCode").Value is 99u &&
            Find("future", "state") is { Value: null, ValueStatus: "Unresolved" },
            "Unknown SCM state codes remain observable");

        check(Find("running", "startMode") is { Value: "Automatic", EvidenceType: "Configured" } &&
            Find("running", "state") is { Value: "Running", EvidenceType: "Observed" },
            "Configured startup and observed runtime state have distinct provenance");
        check(Find("stopped", "startMode").ValueStatus == "NotAccessible" &&
            Find("pending", "startMode").ValueStatus == "NotCollected" &&
            Find("future", "startMode") is { Value: null, ValueStatus: "Unresolved" } &&
            Find("future", "startModeCode").Value is 91u,
            "Denied, unqueried and unknown start types remain distinct");
        check(Find("scm", "configurationLimitReached").Value is true,
            "The configuration budget is visible even when enumeration is also truncated");

        check(Find("running", "delayedAutomaticStart") is { Value: true, EvidenceType: "Configured" } &&
            Find("plain-auto", "delayedAutomaticStart") is { Value: false, ValueStatus: "Present" } &&
            Find("manual", "delayedAutomaticStart") is { Value: null, ValueStatus: "NotApplicable" } &&
            Find("stopped", "delayedAutomaticStart").ValueStatus == "NotAccessible",
            "Delayed start distinguishes true, false, inapplicable and unreadable settings");

        (uint ServiceType, string? Expected)[] hostCases =
        [
            (0x10, "OwnProcess"), (0x20, "SharedProcess"),
            (0x110, "OwnProcess"), (0x120, "SharedProcess"),
            (0x50, "OwnProcess"), (0x60, "SharedProcess"),
            (0xd0, "OwnProcess"), (0xe0, "SharedProcess"),
            (0, null), (0x01, null), (0x21, null), (0x30, null), (0x40, null), (0x70, null),
            (0x80, null), (0x90, null), (0x150, null), (0x220, null), (0x80000010, null),
        ];
        for (int i = 0; i < hostCases.Length; i++)
        {
            var (serviceType, expected) = hostCases[i];
            var stoppedService = new WindowsServiceCollector(() => true, _ => new Snapshot(
                [new Entry("fixture-host", "Fixture Host", 1, 123, ServiceType: serviceType)], time, false));
            var hostResult = await stoppedService.CollectAsync(default);
            var hosting = hostResult.Observations.Single(item => item.Field == "processHosting");
            var pid = hostResult.Observations.Single(item => item.Field == "processId");
            check(Equals(hosting.Value, expected) && hosting.ValueStatus == (expected is null ? "Unresolved" : "Present") &&
                hosting.EvidenceType == "Observed" && hosting.ObservedAtUtc == time &&
                hosting.Source == "Service Control Manager:EnumServicesStatusExW" &&
                pid is { Value: null, ValueStatus: "NotApplicable" },
                $"SCM process hosting fixture {i}: observed type preserves unknowns and never implies a live process");
        }

        var maskCases = Enumerable.Range(0, 512).Select(value => (uint)value)
            .Concat([uint.MaxValue, 0x80000010u, 0x80000020u, 0x00000210u]).ToArray();
        var syntheticServices = maskCases.Select((mask, index) =>
            new Entry($"mask-{index:D3}", "Synthetic service", 4, 321, ServiceType: mask)).ToArray();
        var allMasks = await new WindowsServiceCollector(() => true, _ => new Snapshot(syntheticServices, time, false))
            .CollectAsync(default);
        var modeled = allMasks.Observations.Where(item => item.Field == "processHosting")
            .ToDictionary(item => item.Entity, StringComparer.Ordinal);
        var allowed = hostCases.Where(item => item.Expected is not null).ToDictionary(item => item.ServiceType);
        check(modeled.Count == syntheticServices.Length && maskCases.Select((mask, index) =>
        {
            var observation = modeled[syntheticServices[index].Name];
            return allowed.TryGetValue(mask, out var expected)
                ? observation is { ValueStatus: "Present" } && Equals(observation.Value, expected.Expected)
                : observation is { Value: null, ValueStatus: "Unresolved" };
        }).All(match => match), "All low SCM combinations and selected high bits retain an exact allowlist");
        check(allMasks.Observations.Count(item => item.Field == "processId" &&
                item is { Value: 321u, ValueStatus: "Present" }) == syntheticServices.Length,
            "An independently valid PID never turns an unknown hosting flag combination into a classified host model");

        check(Find("scm:coverage", "sampledVisibleServices") is
                { Value: 6, Unit: "count", EvidenceType: "Inferred" } &&
            Find("scm:coverage", "visibleServiceSampleTruncated").Value is true &&
            Find("scm:coverage", "stateStopped").Value is 3 &&
            Find("scm:coverage", "stateRunning").Value is 1 &&
            Find("scm:coverage", "stateUnresolved").Value is 1,
            "Service aggregate states describe only the bounded visible sample, with unknown states explicit");
        var hostingSummary = allMasks.Observations.Where(item => item.Entity == "scm:coverage").ToDictionary(item => item.Field);
        check(hostingSummary["hostingOwnProcess"].Value is 4 &&
            hostingSummary["hostingSharedProcess"].Value is 4 &&
            hostingSummary["hostingUnresolved"].Value is int missed && missed == syntheticServices.Length - 8,
            "Hosting resolution counts are independent from state and from repeated process IDs");

        check(Find("scm:configurationCoverage:running", "sampledServices").Value is 1 &&
            Find("scm:configurationCoverage:running", "startModeReported").Value is 1 &&
            Find("scm:configurationCoverage:stopped", "sampledServices").Value is 3 &&
            Find("scm:configurationCoverage:stopped", "startModeReported").Value is 2 &&
            Find("scm:configurationCoverage:stopped", "startModeUnavailable").Value is 1,
            "Reported start mode and missing configuration are summarized independently for running and stopped services");
        check(Find("scm:configurationCoverage:otherState", "sampledServices") is
                { Value: 2, Unit: "count", EvidenceType: "Inferred" } &&
            Find("scm:configurationCoverage:otherState", "startModeUnavailable").Value is 2,
            "Transitional state and an unrecognized configured mode do not imply observed running state");

        var processCoverage = await new WindowsServiceCollector(() => true, _ => new Snapshot(
        [
            new Entry("running", "Running", 4, 321),
            new Entry("paused-missing", "Paused", 7, 0),
            new Entry("stopped-stale", "Stopped", 1, 123),
            new Entry("pending", "Pending", 2, 654),
            new Entry("unknown", "Future state", 99, 99)
        ], time, false)).CollectAsync(default);
        var processSummary = processCoverage.Observations.Where(item => item.Entity == "scm:coverage")
            .ToDictionary(item => item.Field);
        check(processSummary["processIdReported"] is { Value: 1, Unit: "count", EvidenceType: "Inferred" } &&
            processSummary["processIdExpectedButMissing"].Value is 1 &&
            processSummary["processIdNotApplicable"].Value is 1 &&
            processSummary["processIdStateUncertain"].Value is 2,
            "PID coverage distinguishes missing expected evidence from stopped and uncertain states");
        check(processCoverage.Observations.Count(item => item.Field == "processId" && item.Value is not null) == 1 &&
            processSummary["sampledVisibleServices"].Value is 5,
            "Coverage counts account for every service without making stale PIDs usable");

        var delayedCoverage = await new WindowsServiceCollector(() => true, _ => new Snapshot(
        [
            new Entry("delayed", "Delayed", 4, 321, new Configuration(2, "Present", time, true, "Present")),
            new Entry("immediate", "Immediate", 1, 0, new Configuration(2, "Present", time, false, "Present")),
            new Entry("flag-denied", "Flag denied", 4, 0, new Configuration(2, "Present", time, null, "NotAccessible")),
            new Entry("flag-invalid", "Flag invalid", 4, 0, new Configuration(2, "Present", time, null, "Present")),
            new Entry("mode-denied", "Mode denied", 4, 0, new Configuration(2, "NotAccessible", time, true, "Present")),
            new Entry("manual", "Manual", 1, 0, new Configuration(3, "Present", time))
        ], time, false)).CollectAsync(default);
        var delayedSummary = delayedCoverage.Observations.Where(item => item.Entity == "scm:delayedStartCoverage")
            .ToDictionary(item => item.Field);
        check(delayedSummary["configuredAutomaticServices"] is { Value: 4, Unit: "count", EvidenceType: "Inferred" } &&
            delayedSummary["delayEnabled"].Value is 1 && delayedSummary["delayDisabled"].Value is 1 &&
            delayedSummary["delayUnavailable"].Value is 2,
            "Delayed-start coverage includes only known automatic services and does not treat an unknown flag as false");

        var grouped = await new WindowsServiceCollector(() => true, _ => new Snapshot(
        [
            new Entry("shared-a", "Shared A", 4, 501, ServiceType: 0x20),
            new Entry("shared-b", "Shared B", 4, 501, ServiceType: 0x20),
            new Entry("shared-alone", "Shared Alone", 4, 502, ServiceType: 0x20),
            new Entry("shared-stopped", "Stopped", 1, 501, ServiceType: 0x20),
            new Entry("shared-conflict", "Conflicting shared", 4, 503, ServiceType: 0x20),
            new Entry("own-conflict", "Conflicting own", 4, 503, ServiceType: 0x10),
        ], time, true)).CollectAsync(default);
        Observation HostCoverage(string field) => grouped.Observations.Single(item =>
            item.Entity == "scm:coverage" && item.Field == field);
        check(HostCoverage("sampledCorroboratedSharedHosts") is { Value: 1, EvidenceType: "Inferred", Unit: "count" } &&
            HostCoverage("sampledServicesInCorroboratedSharedHosts").Value is 2 &&
            HostCoverage("sampledSharedServicesWithoutCorroboratedHost").Value is 3,
            "Only multiple compatible observed services sharing a valid same-snapshot PID corroborate ownership");
        check(grouped.Observations.All(item => !item.Field.Contains("Cpu", StringComparison.OrdinalIgnoreCase) &&
                                               !item.Field.Contains("Memory", StringComparison.OrdinalIgnoreCase)),
            "Host grouping emits no per-service CPU or memory inference");

        var unsupported = new WindowsServiceCollector(() => false, _ => throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "09") is WindowsServiceCollector,
            "The Windows service collector is independently registered and platform-guarded");
    }
}
