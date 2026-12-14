using EMI.Application;
using EMI.Reporting;
using EMI.Application.Analysis;
using System.Text.Json;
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
        CheckScopedServiceDeclarations(check);
        CheckApprovedServiceOrigins(check);
        await CheckScopedServiceCollectorAsync(check);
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

        var unelevated = await new WindowsServiceCollector(() => true, _ => new Snapshot([], time, false), () => false)
            .CollectAsync(default);
        var denied = await new WindowsServiceCollector(() => true, _ => throw new UnauthorizedAccessException(), () => true)
            .CollectAsync(default);
        var readFailure = await new WindowsServiceCollector(() => true, _ => throw new IOException(), () => null)
            .CollectAsync(default);
        bool Contains(Collection report, string field, object? value, string status = "Present") =>
            report.Observations.Any(o => o.Field == field && Equals(o.Value, value) && o.ValueStatus == status);
        check(Contains(unelevated, "enumerationTokenElevated", false) &&
            Contains(unelevated, "enumerationOutcome", "Completed") &&
            denied.Status == RunStatus.AccessDenied && Contains(denied, "enumerationTokenElevated", true) &&
            Contains(denied, "enumerationOutcome", "AccessDenied") &&
            denied.Observations.All(o => o.Field is "enumerationTokenElevated" or "enumerationOutcome") &&
            readFailure.Status == RunStatus.Failed && Contains(readFailure, "enumerationTokenElevated", null, "Unresolved") &&
            Contains(readFailure, "enumerationOutcome", "ReadError"),
            "A token observation describes only the current read; an elevated token does not guarantee visibility, and unknown elevation is not false");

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
    private static async Task CheckScopedServiceCollectorAsync(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), snapshot = Guid.NewGuid(), service = Guid.NewGuid(), other = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.Zero);
        var clock = new ServiceFixtureClock(now);
        var approval = new ApprovedSuppliedServiceScope(scope, snapshot, service, now.AddMinutes(-1), now.AddMinutes(1));
        var catalog = new SuppliedServiceOrigin<bool>(scope, snapshot, service, now, ServiceOriginCoverage.Observed, true);
        var publisher = new SuppliedServiceOrigin<SuppliedServicePublisher>(scope, snapshot, service, now,
            ServiceOriginCoverage.Observed, SuppliedServicePublisher.Windows);
        var config = new SuppliedServiceConfiguration(scope, service, now,
            new(ServiceConfigCoverage.Complete, [new(other, ServiceDependencyKind.Service)]),
            new(ServiceConfigCoverage.Complete, []), new(ServiceConfigCoverage.Complete, []),
            DeclaredServiceStart.Manual, DeclaredServiceArchitecture.X64, "10.0.4.2");
        var supplied = new SuppliedServiceScanInputs([catalog], [publisher], new(snapshot, config));
        int calls = 0;
        ValueTask<SuppliedServiceScanInputs> Supply(ApprovedSuppliedServiceScope grant, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            if (grant != approval)
                throw new InvalidOperationException("Unexpected grant");
            calls++;
            return ValueTask.FromResult(supplied);
        }
        check((await new ScopedServiceEvidenceCollector(approval with { Snapshot = Guid.Empty }, Supply, clock)
            .CollectAsync(default)).Status == RunStatus.Skipped && calls == 0,
            "A missing approved snapshot never invokes the service evidence provider.");
        var collector = new ScopedServiceEvidenceCollector(approval, Supply, clock);
        var scan = await new Scanner(new CollectorRegistry([collector]), clock)
            .ScanAsync("fixture-machine", "custom", [collector.Descriptor], default);
        var rows = scan.Runs.Single().Result.Observations;
        check(scan.Status == RunStatus.Partial && calls == 1 &&
            rows.Any(row => row is { Field: "declaredOriginAssessment", Value: "BothReportWindowsOrigin" }) &&
            rows.Any(row => row is { Field: "catalogSourceCoverage", Value: "Complete" }) &&
            rows.Any(row => row is { Field: "publisherSourceCoverage", Value: "Complete" }) &&
            rows.Any(row => row is { Field: "declaredStartMode", Value: "Manual" }) &&
            rows.Any(row => row is { Field: "dependsOnServiceCount", Value: 1 }),
            "The normal scanner joins independently supplied origin and configuration without a live service claim.");

        var foreign = new ScopedServiceEvidenceCollector(approval, (_, _) =>
            ValueTask.FromResult(supplied with { Configuration = new(other, config) }), clock);
        var split = await foreign.CollectAsync(default);
        check(split.Observations.Any(row => row is { Field: "declaredOriginAssessment", Value: "BothReportWindowsOrigin" }) &&
            split.Observations.Any(row => row is { Entity: "services.approvedCoverage", Field: "configuration", Value: "Partial" }) &&
            split.Observations.All(row => row.Field != "declaredStartMode"),
            "A foreign configuration snapshot cannot overwrite legitimate independent origin evidence.");

        var folder = Directory.CreateTempSubdirectory("emi-approved-scoped-service-");
        try
        {
            ReportWriter.Write(scan, folder);
            var report = ReportValidator.LoadSnapshot(folder);
            string html = File.ReadAllText(Path.Combine(folder.FullName, "index.html"));
            string json = File.ReadAllText(Path.Combine(folder.FullName, "summary.json"));
            check(report is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("BothReportWindowsOrigin", StringComparison.Ordinal) &&
                html.Contains("declaredStartMode", StringComparison.Ordinal) &&
                html.Contains("catalogSourceCoverage", StringComparison.Ordinal) &&
                json.Contains("publisherSourceCoverage", StringComparison.Ordinal) &&
                new[] {scope, snapshot, service, other}.All(id => !html.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase) &&
                    !json.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase)),
                "Verified HTML and JSON include scoped categories and not internal service or dependency identifiers.");
        }
        finally { folder.Delete(recursive: true); }

        var third = Guid.NewGuid();
        var extra = new[] { other, third };
        var batchApproval = approval with { AdditionalOriginServices = extra };
        int batchReads = 0;
        var batchInputs = supplied with
        {
            Catalog = [catalog, catalog with { Service = other, Value = false },
                catalog with { Service = third, Coverage = ServiceOriginCoverage.AccessDenied, Value = null }],
            Publishers = [publisher, publisher with { Service = other, Value = SuppliedServicePublisher.Other }]
        };
        ValueTask<SuppliedServiceScanInputs> Batch(ApprovedSuppliedServiceScope grant, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            check(grant.AdditionalOriginServices!.SequenceEqual(new[] { other, third }),
                "Batch approval is frozen before access and retains its exact service order.");
            batchReads++;
            return ValueTask.FromResult(batchInputs);
        }
        var badBatch = new ScopedServiceEvidenceCollector(
            batchApproval with { AdditionalOriginServices = [other, other] }, Batch, clock);
        check((await badBatch.CollectAsync(default)).Status == RunStatus.Skipped && batchReads == 0,
            "Duplicate service references cannot invoke the origin provider.");
        var invalidAccess = new ScopedServiceEvidenceCollector(
            batchApproval with { EnumerationScopes = (ServiceEnumerationScopes)8 }, Batch, clock);
        check((await invalidAccess.CollectAsync(default)).Status == RunStatus.Skipped && batchReads == 0,
            "An unrecognized enumeration scope cannot invoke the provider.");
        var enumerationScope = batchApproval with
        { EnumerationScopes = ServiceEnumerationScopes.Standard | ServiceEnumerationScopes.Elevated };
        var enumerationInput = batchInputs with
        {
            Enumeration =
            [
                new(scope, snapshot, service, now, ServiceEnumerationScopes.Standard, ServiceEnumerationOutcome.AccessDenied),
                new(scope, snapshot, service, now, ServiceEnumerationScopes.Elevated, ServiceEnumerationOutcome.Visible),
                new(scope, snapshot, other, now, ServiceEnumerationScopes.Standard, ServiceEnumerationOutcome.Missing),
                new(scope, snapshot, other, now, ServiceEnumerationScopes.Elevated, ServiceEnumerationOutcome.Visible),
                new(scope, snapshot, third, now, ServiceEnumerationScopes.Elevated, ServiceEnumerationOutcome.Visible)
            ]
        };
        var enumeration = await new ScopedServiceEvidenceCollector(enumerationScope, (_, _) =>
            ValueTask.FromResult(enumerationInput), clock).CollectAsync(default);
        check(enumeration.Observations.Any(r => r is { Entity: "services.approvedEnumeration.Standard", Field: "AccessDeniedCount", Value: 1 }) &&
            enumeration.Observations.Any(r => r is { Entity: "services.approvedEnumeration.Standard", Field: "NotCollectedCount", Value: 1 }) &&
            enumeration.Observations.Any(r => r is { Entity: "services.approvedEnumeration.Elevated", Field: "VisibleCount", Value: 3 }) &&
            enumeration.Observations.Any(r => r is { Field: "declaredOriginAssessment", Value: "BothReportWindowsOrigin" }),
            "Access-scope coverage stays independent of origin declarations and distinguishes denied from missing.");
        check(enumeration.Observations.Any(r => r is { Field: "elevatedVisibleOnlyCount", Value: 1 }) &&
            enumeration.Observations.Any(r => r is { Field: "incompleteComparisonCount", Value: 2 }),
            "Only comparable visible/missing pairs contribute to access-scope differences.");
        check(enumeration.Observations.Any(r => r is { Entity: "services.approvedOrigin:1", Field: "standardEnumerationOutcome", Value: "AccessDenied" }) &&
            enumeration.Observations.Any(r => r is { Entity: "services.approvedOrigin:1", Field: "enumerationComparisonOutcome", Value: "Incomplete" }) &&
            enumeration.Observations.Any(r => r is { Entity: "services.approvedOrigin:2", Field: "enumerationComparisonOutcome", Value: "ElevatedVisibleOnly" }) &&
            enumeration.Observations.Any(r => r is { Entity: "services.approvedOrigin:3", Field: "standardEnumerationOutcome", Value: "NotSupplied" }),
            "The same anonymous slot retains independent per-scope observations and compares only complete pairs.");
        var explicitOmission = await new ScopedServiceEvidenceCollector(enumerationScope, (_, _) =>
            ValueTask.FromResult(enumerationInput with
            {
                Enumeration = [.. enumerationInput.Enumeration!,
                    new(scope, snapshot, third, now, ServiceEnumerationScopes.Standard, ServiceEnumerationOutcome.NotCollected)]
            }), clock).CollectAsync(default);
        check(enumeration.Observations.Any(r => r is { Entity: "services.approvedEnumeration.Standard", Field: "unsuppliedMemberCount", Value: 1 }) &&
            explicitOmission.Observations.Any(r => r is { Entity: "services.approvedEnumeration.Standard", Field: "unsuppliedMemberCount", Value: 0 }) &&
            explicitOmission.Observations.Any(r => r is { Entity: "services.approvedEnumeration.Standard", Field: "explicitlyUncollectedMemberCount", Value: 1 }) &&
            explicitOmission.Observations.Any(r => r is { Entity: "services.approvedOrigin:3", Field: "standardEnumerationOutcome", Value: "NotCollected" }) &&
            explicitOmission.Observations.Any(r => r is { Entity: "services.approvedOrigin:3", Field: "enumerationComparisonOutcome", Value: "Incomplete" }),
            "The supplied uncollected outcome and an omitted sample retain separate provenance without implying missing service visibility.");
        string slotJson = JsonSerializer.Serialize(enumeration.Observations, ReportWriter.Json);
        check(new[] { scope, snapshot, service, other, third }.All(id =>
                !slotJson.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase)),
            "Joining access-scope samples to origin slots does not disclose opaque identifiers.");
        var gridFolder = Directory.CreateTempSubdirectory("emi-approved-service-grid-");
        try
        {
            var gridScan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now,
                enumeration.Status, [new(Guid.NewGuid(), new("09", "Windows services"), now, now, 0, enumeration)]);
            ReportWriter.Write(gridScan, gridFolder);
            string html = File.ReadAllText(Path.Combine(gridFolder.FullName, "index.html"));
            check(ReportValidator.LoadSnapshot(gridFolder).Validation.Valid &&
                html.Contains("Approved service visibility and origin", StringComparison.Ordinal) &&
                html.Contains("<th scope=\"row\">Selection 2</th><td>Other publisher declared</td><td>Evidence supplied</td><td>Evidence supplied</td><td>Not observed in sample</td><td>Observed</td><td>Observed under elevated access only</td>", StringComparison.Ordinal) &&
                html.Contains("<td>No sample supplied</td><td>Observed</td><td>Incomplete evidence</td>", StringComparison.Ordinal) &&
                html.Contains("Recorded observations", StringComparison.Ordinal) &&
                new[] { scope, snapshot, service, other, third }.All(id =>
                    !html.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase)),
                "The offline summary groups anonymous scoped evidence without dropping raw observation detail.");
        }
        finally { gridFolder.Delete(recursive: true); }
        var oldEnumeration = enumerationInput with
        {
            Enumeration =
            [
                new(scope, snapshot, service, now.AddMinutes(-11), ServiceEnumerationScopes.Standard, ServiceEnumerationOutcome.Visible),
                new(scope, snapshot, service, now, ServiceEnumerationScopes.Elevated, ServiceEnumerationOutcome.Visible)
            ]
        };
        var oldResult = await new ScopedServiceEvidenceCollector(enumerationScope with { StartsAt = now.AddMinutes(-20) },
            (_, _) => ValueTask.FromResult(oldEnumeration), clock).CollectAsync(default);
        check(oldResult.Observations.Any(r => r is { Field: "outsideComparisonWindowCount", Value: 1 }) &&
            oldResult.Observations.Any(r => r is { Field: "bothVisibleCount", Value: 0 }) &&
            oldResult.Observations.Any(r => r is { Entity: "services.approvedOrigin:1", Field: "enumerationComparisonOutcome", Value: "OutsideComparisonWindow" }),
            "Old access-scope captures cannot certify contemporaneous agreement.");
        var standardOnly = await new ScopedServiceEvidenceCollector(enumerationScope with
            { EnumerationScopes = ServiceEnumerationScopes.Standard }, (_, _) =>
            ValueTask.FromResult(enumerationInput), clock).CollectAsync(default);
        check(standardOnly.Observations.All(r => r.Entity != "services.approvedEnumeration.Elevated" &&
                r.Field is not ("elevatedEnumerationOutcome" or "enumerationComparisonOutcome")) &&
            standardOnly.Observations.Any(r => r is { Field: "rejectedEvidenceCount", Value: 3 }),
            "An unapproved access scope cannot publish enumeration evidence.");
        var batch = new ScopedServiceEvidenceCollector(batchApproval, Batch, clock);
        extra[0] = Guid.NewGuid();
        var batchScan = await new Scanner(new CollectorRegistry([batch]), clock)
            .ScanAsync("fixture-machine", "custom", [batch.Descriptor], default);
        var batchRows = batchScan.Runs.Single().Result.Observations;
        check(batchScan.Status == RunStatus.Partial &&
            batchRows.Any(row => row is { Entity: "services.approvedOrigin:1", Field: "declaredOriginAssessment", Value: "BothReportWindowsOrigin" }) &&
            batchRows.Any(row => row is { Entity: "services.approvedOrigin:2", Field: "declaredOriginAssessment", Value: "OtherPublisherDeclared" }) &&
            batchRows.Any(row => row is { Entity: "services.approvedOrigin:3", Field: "catalogCoverage", Value: "NotAccessible" }) &&
            batchRows.Count(row => row.Field == "declaredStartMode") == 1,
            "One scoped scan reports known and denied origins across the batch without expanding configuration scope.");

        batchInputs = batchInputs with { Catalog = Enumerable.Repeat(catalog, 257).ToArray() };
        var exhausted = await batch.CollectAsync(default);
        check(exhausted.Observations.Any(row => row is { Field: "catalogSourceLimit", Value: "OutsideSourceBudget" }) &&
            exhausted.Observations.Any(row => row is { Entity: "services.approvedOrigin:2", Field: "reportedPublisherCategory", Value: "Other" }) &&
            exhausted.Observations.Any(row => row.Field == "declaredStartMode"),
            "Over-budget catalog evidence does not erase the supplied publisher source or approved primary configuration.");

        var batchFolder = Directory.CreateTempSubdirectory("emi-approved-service-batch-");
        try
        {
            ReportWriter.Write(batchScan, batchFolder);
            foreach (string file in new[] { "index.html", "summary.json" })
            {
                string rendered = File.ReadAllText(Path.Combine(batchFolder.FullName, file));
                check(ReportValidator.LoadSnapshot(batchFolder) is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                    rendered.Contains("OtherPublisherDeclared", StringComparison.Ordinal) &&
                    new[] { scope, snapshot, service, other, third }.All(id =>
                        !rendered.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase)),
                    "Restricted standard output exports per-service origin labels but no opaque references.");
            }
        }
        finally { batchFolder.Delete(recursive: true); }

        var late = new ScopedServiceEvidenceCollector(approval, (_, _) =>
        {
            clock.Now = approval.ExpiresAt;
            return ValueTask.FromResult(supplied);
        }, clock);
        check((await late.CollectAsync(default)) is { ErrorCode: "ServiceEvidenceWindowClosed", Observations.Count: 0 },
            "Expired evidence is excluded before any report rows are emitted.");
    }

    private sealed class ServiceFixtureClock(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static void CheckApprovedServiceOrigins(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), snapshot = Guid.NewGuid(), service = Guid.NewGuid(), foreign = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.Zero);
        const ServiceOriginCoverage observed = ServiceOriginCoverage.Observed;
        var catalog = new SuppliedServiceOrigin<bool>(scope, snapshot, service, now, observed, true);
        var publisher = new SuppliedServiceOrigin<SuppliedServicePublisher>(scope, snapshot, service, now, observed,
            SuppliedServicePublisher.Windows);
        Collection Project(SuppliedServiceOrigin<bool>[]? a, SuppliedServiceOrigin<SuppliedServicePublisher>[]? b) =>
            ApprovedServiceOriginReport.Project(scope, snapshot, now.AddHours(-1), now, [service], a, b);
        static object? Value(Collection report, string field) => report.Observations.Single(row => row.Field == field).Value;

        var matched = Project([catalog, catalog], [publisher]);
        var conflict = Project([catalog], [publisher with { Value = SuppliedServicePublisher.Other }]);
        check(matched.Status == RunStatus.Success && Value(matched, "declaredOriginAssessment") is "BothReportWindowsOrigin" &&
            conflict.Status == RunStatus.Partial && Value(conflict, "declaredOriginAssessment") is "ConflictingOrigin",
            "Independent declarations can agree or conflict without treating duplicated evidence as a second source.");

        var denied = Project([catalog with { Value = false }], [publisher with
            { Coverage = ServiceOriginCoverage.AccessDenied, Value = null }]);
        var foreignPublisher = Project([catalog], [publisher with { Snapshot = foreign }]);
        check(Value(denied, "catalogListed") is false && Value(denied, "publisherCoverage") is "NotAccessible" &&
            Value(denied, "declaredOriginAssessment") is "Unresolved" &&
            Value(foreignPublisher, "publisherCoverage") is "SlotNotSupplied" &&
            Value(foreignPublisher, "declaredOriginAssessment") is "WindowsCatalogOnly",
            "No catalog listing is not third-party proof, and a foreign capture cannot corroborate an origin.");

        var skewed = Project([catalog], [publisher with { CapturedAt = now.AddMinutes(-11) }]);
        var ambiguous = Project([catalog, catalog with { Value = false }], [publisher]);
        var other = Project([catalog with { Value = false }], [publisher with { Value = SuppliedServicePublisher.Other }]);
        check(Value(skewed, "declaredOriginAssessment") is "OutsideComparisonWindow" &&
            Value(ambiguous, "catalogCoverage") is "Ambiguous" &&
            Value(other, "declaredOriginAssessment") is "OtherPublisherDeclared",
            "Skew and conflicting source rows prevent agreement, while explicit other-publisher evidence remains declared only.");

        var sameClaims = Project([catalog, catalog with { CapturedAt = now.AddMinutes(-11) }], [publisher]);
        check(sameClaims.Status == RunStatus.Success &&
            sameClaims.Observations.Single(row => row.Field == "catalogListed").ObservedAtUtc == now &&
            Value(sameClaims, "declaredOriginAssessment") is "BothReportWindowsOrigin",
            "Equivalent declarations at two accepted times use the latest capture and do not look ambiguous.");

        var withoutCatalog = Project(null, [publisher with { Coverage = ServiceOriginCoverage.Unsupported, Value = null }]);
        var withoutPublisher = Project([catalog with { Coverage = ServiceOriginCoverage.AccessDenied, Value = null }], []);
        check(Value(withoutCatalog, "catalogSourceCoverage") is "NotSupplied" &&
            Value(withoutCatalog, "catalogCoverage") is "NotSupplied" &&
            Value(withoutCatalog, "publisherSourceCoverage") is "NotSupported" &&
            Value(withoutPublisher, "catalogSourceCoverage") is "NotAccessible" &&
            Value(withoutPublisher, "publisherSourceCoverage") is "NoSlotsSupplied" &&
            Value(withoutPublisher, "publisherCoverage") is "SlotNotSupplied",
            "Missing feed, unsupported source, access denied and an empty supplied feed are distinct.");

        var explicitUncollected = Project([catalog], [publisher with
            { Coverage = ServiceOriginCoverage.NotCollected, Value = null }]);
        check(Value(explicitUncollected, "publisherSourceCoverage") is "NotCollected" &&
            Value(explicitUncollected, "publisherCoverage") is "NotCollected",
            "A declared uncollected slot remains distinct from an omitted slot in an otherwise supplied source.");
        var originFolder = Directory.CreateTempSubdirectory("emi-origin-only-grid-");
        try
        {
            var run = new CollectorRun(Guid.NewGuid(), new("09", "Windows services"), now, now, 0, foreignPublisher);
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now,
                foreignPublisher.Status, [run]);
            ReportWriter.Write(scan, originFolder);
            string html = File.ReadAllText(Path.Combine(originFolder.FullName, "index.html"));
            check(html.Contains("Approved service visibility and origin", StringComparison.Ordinal) &&
                html.Contains("<td>Windows catalog only</td><td>Evidence supplied</td><td>Selection omitted from supplied source</td><td>Not reported</td><td>Not reported</td><td>Not reported</td>",
                    StringComparison.Ordinal) && !html.Contains(service.ToString(), StringComparison.OrdinalIgnoreCase),
                "Origin-only input renders both sources without implying standard or elevated enumeration.");
        }
        finally { originFolder.Delete(recursive: true); }

        Guid second = Guid.NewGuid();
        var mixedSupport = ApprovedServiceOriginReport.Project(scope, snapshot, now, now, [service, second],
            [catalog, catalog with { Service = second, Coverage = ServiceOriginCoverage.Unsupported, Value = null }],
            [publisher, publisher with { Service = second }]);
        check(mixedSupport.Status == RunStatus.Partial &&
            Value(mixedSupport, "catalogSourceCoverage") is "Partial" &&
            Value(mixedSupport, "publisherSourceCoverage") is "Complete" &&
            mixedSupport.Observations.Any(o => o is { Field: "catalogCoverage", Value: "NotSupported" }) &&
            mixedSupport.Observations.Any(o => o is { Field: "declaredOriginAssessment", Value: "BothReportWindowsOrigin" }),
            "An unsupported slot prevents complete source coverage while preserving evidence for supported slots.");

        var partial = Project([catalog, catalog with { Snapshot = foreign, Value = false },
            catalog with { CapturedAt = now.AddHours(-2), Value = false }],
            [publisher with { CapturedAt = now.AddMinutes(1) }]);
        check(partial.Status == RunStatus.Partial &&
            Value(partial, "catalogScopeRejectedCount") is 1 && Value(partial, "catalogWindowRejectedCount") is 1 &&
            Value(partial, "publisherScopeRejectedCount") is 0 && Value(partial, "publisherWindowRejectedCount") is 1 &&
            Value(partial, "catalogListed") is true && Value(partial, "publisherCoverage") is "OutsideCaptureWindow" &&
            Value(partial, "declaredOriginAssessment") is "WindowsCatalogOnly" &&
            Value(ambiguous, "reportedPublisherCategory") is "Windows",
            "Scope/window rejections remain source-specific and neither rejected nor contradictory rows erase siblings.");

        var over = Project(Enumerable.Repeat(catalog, 257).ToArray(), [publisher]);
        var overPublisher = Project([catalog], Enumerable.Repeat(publisher, 257).ToArray());
        var invalid = ApprovedServiceOriginReport.Project(scope, snapshot, now, now, [service, service], [], []);
        string json = JsonSerializer.Serialize(matched);
        check(over.ErrorCode == "ServiceOriginEvidenceLimit" && invalid.Status == RunStatus.Skipped &&
            Value(over, "catalogCoverage") is "OutsideSourceBudget" &&
            Value(over, "publisherSourceCoverage") is "Complete" && Value(over, "reportedPublisherCategory") is "Windows" &&
            Value(overPublisher, "publisherCoverage") is "OutsideSourceBudget" && Value(overPublisher, "catalogListed") is true &&
            new[] {scope, snapshot, service, foreign}.All(item => !json.Contains(item.ToString(), StringComparison.OrdinalIgnoreCase)),
            "Budget and scope failures do not expose service identities or raw publisher data.");

        var extraCatalog = ApprovedServiceOriginReport.Project(scope, snapshot, now, now, [service],
            new DeclaredCountList<SuppliedServiceOrigin<bool>>(0, [catalog]), [publisher]);
        var shortPublisher = ApprovedServiceOriginReport.Project(scope, snapshot, now, now, [service],
            [catalog], new DeclaredCountList<SuppliedServiceOrigin<SuppliedServicePublisher>>(2, [publisher]));
        var badScope = ApprovedServiceOriginReport.Project(scope, snapshot, now, now,
            new DeclaredCountList<Guid>(1, [service, foreign]), [catalog], [publisher]);
        check(extraCatalog.Status == RunStatus.Partial && extraCatalog.ErrorCode == "ServiceOriginEvidenceInvalid" &&
            Value(extraCatalog, "catalogSourceCoverage") is "InvalidSourceCardinality" &&
            Value(extraCatalog, "reportedPublisherCategory") is "Windows",
            "An underdeclared catalog cannot contribute origin evidence or erase independent publisher evidence.");
        check(shortPublisher.Status == RunStatus.Partial && shortPublisher.ErrorCode == "ServiceOriginEvidenceInvalid" &&
            Value(shortPublisher, "publisherCoverage") is "InvalidSourceCardinality" &&
            Value(shortPublisher, "catalogListed") is true,
            "An overdeclared publisher feed cannot silently establish complete coverage.");
        check(badScope.Status == RunStatus.Skipped && badScope.Observations.Count == 0,
            "A mismatched approved service scope is rejected before projecting observations.");
    }

    private sealed class DeclaredCountList<T>(int declaredCount, T[] items) : IReadOnlyList<T>
    {
        public int Count => declaredCount;
        public T this[int index] => items[index];
        public IEnumerator<T> GetEnumerator() => ((IEnumerable<T>)items).GetEnumerator();
        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
    }

    private static void CheckScopedServiceDeclarations(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), service = Guid.NewGuid(), dependency = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 9, 20, 0, 0, TimeSpan.FromHours(3.5));
        var input = new SuppliedServiceConfiguration(scope, service, now,
            new(ServiceConfigCoverage.Complete, [new(dependency, ServiceDependencyKind.Service),
                new(dependency, ServiceDependencyKind.Service), new(dependency, ServiceDependencyKind.LoadOrderGroup)]),
            new(ServiceConfigCoverage.Complete, [new(ServiceTriggerDirection.Start, ServiceTriggerKind.Network),
                new(ServiceTriggerDirection.Stop, ServiceTriggerKind.Domain)]),
            new(ServiceConfigCoverage.Complete, [new(ServiceRecoveryAction.RestartService, 1000),
                new(ServiceRecoveryAction.RunCommand, 5000)]),
            DeclaredServiceStart.DelayedAutomatic, DeclaredServiceArchitecture.X64, "10.0.4.2", 30, true);
        Collection Project(SuppliedServiceConfiguration? supplied) => ApprovedServiceConfigurationReport.Project(scope, service, now, supplied);
        Observation Get(Collection report, string field) => report.Observations.Single(row => row.Field == field);

        var valid = Project(input);
        check(valid.Status == RunStatus.Success &&
            Get(valid, "dependsOnServiceCount").Value is 1 && Get(valid, "dependsOnLoadOrderGroupCount").Value is 1 &&
            valid.Observations.Where(row => row.Field == "triggerDirection").Select(row => row.Value).SequenceEqual(new object[] {"Start", "Stop"}) &&
            valid.Observations.Where(row => row.Field == "recoveryActionCategory").Select(row => row.Value).SequenceEqual(new object[] {"RestartService", "RunCommand"}) &&
            Get(valid, "declaredImageVersion").Value is "10.0.4.2" &&
            Get(valid, "declaredStartMode").Value is "DelayedAutomatic" &&
            valid.Observations.All(row => row.ObservedAtUtc.Offset == TimeSpan.Zero),
            "Approved service declarations keep relationships, trigger direction, ordered recovery, and binary metadata independent.");
        var limited = Project(input with { Dependencies = new(ServiceConfigCoverage.AccessDenied, []),
            Triggers = new(ServiceConfigCoverage.Partial, []), DeclaredImageVersion = "PRIVATE_PAYLOAD",
            Start = (DeclaredServiceStart)100 });
        check(limited.Status == RunStatus.Partial &&
            Get(limited, "relationshipCoverage").Value is "AccessDenied" && Get(limited, "dependsOnServiceCount").Value is null &&
            Get(limited, "triggerCount").Value is null && Get(limited, "recoveryStepCount").Value is 2 &&
            Get(limited, "declaredImageVersion").ValueStatus == "InvalidEvidence" &&
            Get(limited, "declaredStartMode").ValueStatus == "InvalidEvidence",
            "Denied, partial and malformed declarations cannot imply zero or suppress independent recovery data.");
        var invalid = Project(input with { Recovery = new(ServiceConfigCoverage.AccessDenied, []) });
        var empty = Project(input with { Triggers = new(ServiceConfigCoverage.Complete, []) });
        check(Get(invalid, "recoveryCoverage").Value is "Invalid" && Get(empty, "triggerCount").Value is 0 &&
            Project(null) is { ErrorCode: "ServiceConfigurationNotCollected" } &&
            Project(input with { Service = Guid.NewGuid() }) is { ErrorCode: "ServiceConfigurationScopeNotApproved", Observations.Count: 0 },
            "Empty, denied-with-payload, missing, and foreign evidence remain distinct.");

        var directory = Directory.CreateTempSubdirectory("emi-approved-service-config-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, valid.Status,
                [new(Guid.NewGuid(), new("09", "Windows services"), now, now, 0, valid)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("recoveryActionCategory", StringComparison.Ordinal) &&
                html.Contains("No live SCM", StringComparison.Ordinal) &&
                new[] {scope, service, dependency}.All(identifier => !html.Contains(identifier.ToString("N"), StringComparison.Ordinal) &&
                    !json.Contains(identifier.ToString("N"), StringComparison.Ordinal)),
                "Standard reports omit service and relationship identities, and declare no actions or live access.");
        }
        finally { directory.Delete(recursive: true); }
    }
}
