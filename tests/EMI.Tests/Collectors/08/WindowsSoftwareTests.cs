using EMI.Application;
using EMI.Domain;
using EMI.Application.Analysis;
using EMI.Reporting;
using System.Text.Json;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;
using Registration = EMI.Infrastructure.Windows.Collectors.WindowsSoftwareCollector.Registration;
using RegistrySource = EMI.Infrastructure.Windows.Collectors.WindowsSoftwareCollector.RegistrySource;

internal static class WindowsSoftwareTests
{
    private static async Task CheckScopedSoftwareInventoryAsync(Action<bool, string> check)
    {
        var clock = new SoftwareFixtureClock(new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.Zero));
        var now = clock.GetUtcNow();
        var scope = Guid.NewGuid();
        var snapshot = Guid.NewGuid();
        const ApprovedSoftwareInventorySources all = ApprovedSoftwareInventorySources.PackageDeclaration |
            ApprovedSoftwareInventorySources.EnabledFeatures | ApprovedSoftwareInventorySources.PortableMarkers |
            ApprovedSoftwareInventorySources.InstalledPackages;
        var approval = new ApprovedSoftwareInventoryScope(scope, snapshot, now.AddMinutes(-1), now.AddMinutes(1), all);
        ReadOnlyMemory<byte> manifest = """
            <Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">
              <Identity Name="emi-fixture-not-a-real-app" Publisher="CN=EMI_FIXTURE_CANARY" Version="1.2.3.4" ProcessorArchitecture="x64"/>
              <Applications><Application Id="fixture"/></Applications>
            </Package>
            """u8.ToArray();
        var input = new SuppliedSoftwareInventoryInputs(new(scope, snapshot, now, MsixManifestReadStatus.Read, manifest),
            new(scope, snapshot, now, SuppliedInventoryCountCoverage.AccessDenied),
            new(scope, snapshot, now, SuppliedInventoryCountCoverage.Observed, 0),
            new(scope, snapshot, now, SuppliedInventoryCountCoverage.Observed, 2));
        int calls = 0;
        ValueTask<SuppliedSoftwareInventoryInputs> Supply(ApprovedSoftwareInventoryScope _, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            calls++;
            return ValueTask.FromResult(input);
        }

        var denied = new ScopedSoftwareInventoryCollector(approval with { Sources = (ApprovedSoftwareInventorySources)16 },
            Supply, clock);
        check((await denied.CollectAsync(default)).Status == RunStatus.Skipped && calls == 0,
            "An unrecognized software approval cannot call the provider.");
        var selected = new ScopedSoftwareInventoryCollector(approval with { Sources = ApprovedSoftwareInventorySources.PortableMarkers },
            Supply, clock);
        var selectedReport = await selected.CollectAsync(default);
        check(selectedReport.Observations.All(row => row.Entity == "software.approvedPortableMarkers"),
            "A caller cannot add an unapproved software source just by supplying it.");

        var collector = new ScopedSoftwareInventoryCollector(approval, Supply, clock);
        var scan = await new Scanner(new CollectorRegistry([collector]), clock)
            .ScanAsync("fixture-machine", "custom", [collector.Descriptor], default);
        var rows = scan.Runs.Single().Result.Observations;
        check(rows.Any(row => row is { Field: "declaredVersion", Value: "1.2.3.4" }) &&
            rows.Any(row => row is { Field: "enabledFeatureCount", Value: null, ValueStatus: "NotAccessible" }) &&
            rows.Any(row => row is { Field: "portableMarkerCount", Value: 0, ValueStatus: "Present" }) &&
            rows.Any(row => row is { Field: "observedInstalledPackageCount", Value: 2, ValueStatus: "Present" }),
            "The separately supplied installed count survives a denied feature source and differs from the observed marker count.");

        var folder = Directory.CreateTempSubdirectory("emi-approved-software-inventory-");
        try
        {
            ReportWriter.Write(scan, folder);
            var report = ReportValidator.LoadSnapshot(folder);
            string html = File.ReadAllText(Path.Combine(folder.FullName, "index.html"));
            string json = File.ReadAllText(Path.Combine(folder.FullName, "summary.json"));
            check(report is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("1.2.3.4", StringComparison.Ordinal) && json.Contains("1.2.3.4", StringComparison.Ordinal) &&
                html.Contains("observedInstalledPackageCount", StringComparison.Ordinal) &&
                json.Contains("portableMarkerCount", StringComparison.Ordinal) &&
                new[] {scope.ToString(), snapshot.ToString(), "EMI_FIXTURE_CANARY", "emi-fixture-not-a-real-app"}.All(token =>
                    !html.Contains(token, StringComparison.OrdinalIgnoreCase) && !json.Contains(token, StringComparison.OrdinalIgnoreCase)),
                "Standard restricted HTML/JSON retain version evidence without manifest identifiers or authorization IDs.");
        }
        finally { folder.Delete(recursive: true); }

        var valid = input;
        input = input with { InstalledPackages = input.InstalledPackages! with
            { Coverage = SuppliedInventoryCountCoverage.AccessDenied, Count = null } };
        var unavailable = await collector.CollectAsync(default);
        check(unavailable.Observations.Any(row => row is { Field: "observedInstalledPackageCount",
                  Value: null, ValueStatus: "NotAccessible" }) &&
              unavailable.Observations.Any(row => row is { Field: "declaredVersion", Value: "1.2.3.4" }) &&
              unavailable.Observations.Any(row => row is { Field: "portableMarkerCount", Value: 0 }),
            "Declaring a package or observing a marker cannot fill a denied installed inventory.");

        input = valid with { Package = valid.Package! with { Snapshot = Guid.NewGuid() },
            PortableMarkers = input.PortableMarkers! with { Count = 8193 } };
        var invalid = await collector.CollectAsync(default);
        check(invalid.Observations.Any(row => row is { Field: "evidenceCoverage", Value: "ScopeMismatch" }) &&
            invalid.Observations.All(row => row.Field != "declaredVersion") &&
            invalid.Observations.Any(row => row is { Field: "observedInstalledPackageCount", Value: 2 }) &&
            invalid.Observations.Any(row => row is { Field: "portableMarkerCount", Value: null, ValueStatus: "LimitExceeded" }),
            "The wrong package snapshot and out-of-budget marker count disclose no evidence values.");

        clock.Utc = approval.ExpiresAt;
        check((await collector.CollectAsync(default)).Status == RunStatus.Skipped && calls == 4,
            "An expired software scope invokes no provider.");
    }

    private static async Task CheckSoftwareCoverageAsync(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.Zero);
        var clock = new SoftwareFixtureClock(now);
        var approval = new ApprovedSoftwareInventoryScope(Guid.NewGuid(), Guid.NewGuid(), now.AddMinutes(-1),
            now.AddMinutes(1), ApprovedSoftwareInventorySources.PackageDeclaration |
            ApprovedSoftwareInventorySources.EnabledFeatures | ApprovedSoftwareInventorySources.PortableMarkers |
            ApprovedSoftwareInventorySources.InstalledPackages);
        SuppliedPackageDeclaration Package(MsixManifestReadStatus status, ReadOnlyMemory<byte> bytes = default) =>
            new(approval.Scope, approval.Snapshot, now, status, bytes);
        SuppliedInventoryCount Count(SuppliedInventoryCountCoverage coverage, int? count = null) =>
            new(approval.Scope, approval.Snapshot, now, coverage, count);

        foreach (var (package, expectedState, expectedParse, expectedRead) in new[]
        {
            (Package(MsixManifestReadStatus.AccessDenied), "NotAccessible", null, "AccessDenied"),
            (Package(MsixManifestReadStatus.Unavailable), "Unresolved", null, "Unavailable"),
            (Package(MsixManifestReadStatus.NotCollected), "NotCollected", null, "NotCollected"),
            (Package(MsixManifestReadStatus.Read), "Missing", "Absent", "Read"),
            (Package(MsixManifestReadStatus.Read, "<badEMI_CANARY"u8.ToArray()), "InvalidXml", "InvalidXml", "Read"),
            (Package(MsixManifestReadStatus.Read, new byte[MsixManifestSummary.MaximumBytes + 1]),
                "LimitExceeded", "LimitExceeded", "Read"),
            (Package(MsixManifestReadStatus.NotCollected, "<badEMI_CANARY"u8.ToArray()), "InvalidEvidence", null, null)
        })
        {
            var input = new SuppliedSoftwareInventoryInputs(package,
                Count(SuppliedInventoryCountCoverage.Observed, 8193),
                Count(SuppliedInventoryCountCoverage.AccessDenied, 42),
                Count(SuppliedInventoryCountCoverage.Observed, 0));
            var collector = new ScopedSoftwareInventoryCollector(approval, (_, _) => ValueTask.FromResult(input), clock);
            var scan = await new Scanner(new CollectorRegistry([collector]), clock)
                .ScanAsync("fixture-machine", "custom", [collector.Descriptor], default);
            var report = scan.Runs.Single().Result;
            var rows = report.Observations;
            const string declaration = "software.approvedPackageDeclaration";
            Observation? Find(string entity, string field) =>
                rows.SingleOrDefault(r => r.Entity == entity && r.Field == field);

            check(report.Status == RunStatus.Partial &&
                Equals(Find(declaration, "evidenceCoverage")?.Value, expectedState) &&
                Equals(Find(declaration, "sourceReadStatus")?.Value, expectedRead) &&
                Equals(Find(declaration, "manifestStatus")?.Value, expectedParse) &&
                rows.Where(r => r.Entity == declaration &&
                    r.Field is "declaredVersion" or "declaredArchitecture" or "applicationDeclarations" or "packageDependencyDeclarations")
                    .All(r => r.Value is null),
                $"Supplied package coverage is {expectedState}; it never invents declaration values.");

            check(Find("software.approvedFeatures", "evidenceCoverage")?.Value is "LimitExceeded" &&
                Find("software.approvedFeatures", "enabledFeatureCount") is { Value: null, ValueStatus: "LimitExceeded" } &&
                Find("software.approvedPortableMarkers", "evidenceCoverage")?.Value is "InvalidEvidence" &&
                Find("software.approvedPortableMarkers", "portableMarkerCount") is { Value: null, ValueStatus: "InvalidEvidence" } &&
                Find("software.approvedInstalledPackages", "observedInstalledPackageCount") is
                    { Value: 0, ValueStatus: "Present", EvidenceType: "Observed" },
                "Over-budget observations, contradictory counts and valid observed zero stay independent.");

            // The chosen scan ID deliberately contains the rejected count as a substring.
            // Compare actual JSON values; unrelated scan/run IDs cannot satisfy or fail the check.
            var fixtureId = Guid.Parse("00008193-0000-4000-8000-000000000001");
            var json = JsonSerializer.Serialize(scan with { ScanId = fixtureId }, ReportWriter.Json);
            using var document = JsonDocument.Parse(json);
            var serialized = document.RootElement.GetProperty("runs")[0].GetProperty("result").GetProperty("observations");
            JsonElement ReadValue(string entity, string field) => serialized.EnumerateArray().Single(row =>
                row.GetProperty("entity").GetString() == entity && row.GetProperty("field").GetString() == field).GetProperty("value");
            check(document.RootElement.GetProperty("scanId").GetGuid() == fixtureId &&
                ReadValue(declaration, "evidenceCoverage").GetString() == expectedState &&
                ReadValue("software.approvedInstalledPackages", "observedInstalledPackageCount").GetInt32() == 0 &&
                ReadValue("software.approvedFeatures", "enabledFeatureCount").ValueKind == JsonValueKind.Null &&
                ReadValue("software.approvedPortableMarkers", "portableMarkerCount").ValueKind == JsonValueKind.Null &&
                !json.Contains("EMI_CANARY", StringComparison.Ordinal),
                "The standard JSON projection retains coverage without publishing rejected counts or raw declarations.");
        }

        var boundaries = new SuppliedSoftwareInventoryInputs(EnabledFeatures: Count(SuppliedInventoryCountCoverage.Observed, 8192),
            PortableMarkers: Count(SuppliedInventoryCountCoverage.Unsupported));
        var boundaryCollector = new ScopedSoftwareInventoryCollector(approval, (_, _) => ValueTask.FromResult(boundaries), clock);
        var boundaryRows = (await boundaryCollector.CollectAsync(default)).Observations;
        check(boundaryRows.Any(r => r is { Field: "enabledFeatureCount", Value: 8192, ValueStatus: "Present" }) &&
            boundaryRows.Any(r => r is { Field: "portableMarkerCount", Value: null, ValueStatus: "NotSupported" }) &&
            boundaryRows.Any(r => r is { Field: "observedInstalledPackageCount", Value: null, ValueStatus: "NotCollected" }),
            "The exact count budget is accepted while unsupported and absent counts remain blank.");
    }

    private static async Task CheckPortableMarkerBatchAsync(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero);
        var clock = new SoftwareFixtureClock(now);
        var scope = Guid.NewGuid();
        var snapshot = Guid.NewGuid();
        var approval = new ApprovedSoftwareInventoryScope(scope, snapshot, now.AddMinutes(-1),
            now.AddMinutes(1), ApprovedSoftwareInventorySources.PortableMarkers | ApprovedSoftwareInventorySources.InstalledPackages);
        var first = Guid.NewGuid();
        var batch = new SuppliedPortableMarkerBatch(scope, snapshot, now,
            [new(first, PortableMarkerState.Present), new(Guid.NewGuid(), PortableMarkerState.Missing)]);
        var input = new SuppliedSoftwareInventoryInputs(InstalledPackages:
            new(scope, snapshot, now, SuppliedInventoryCountCoverage.Observed, 2), PortableMarkerBatch: batch);
        var collector = new ScopedSoftwareInventoryCollector(approval, (_, _) => ValueTask.FromResult(input), clock, reportPortableMarkerSlots: true);
        var rows = (await collector.CollectAsync(default)).Observations;
        check(rows.Any(r => r is { Field: "portableMarkerCount", Value: 1, ValueStatus: "Present" }) &&
            rows.Any(r => r is { Field: "missingMarkerCount", Value: 1 }) &&
            rows.Any(r => r is { Field: "sampledMarkerCount", Value: 2 }),
            "Complete marker evidence counts present and missing observations separately");
        check(rows.Any(r => r is { Entity: "software.approvedPortableMarker.1", Field: "markerMetadataState", Value: "Present" }) &&
            rows.Any(r => r is { Entity: "software.approvedPortableMarker.2", Field: "markerMetadataState", Value: "Missing" }),
            "The local report identifies outcomes by selection order, not file name or reference");
        var aggregate = await new ScopedSoftwareInventoryCollector(approval, (_, _) => ValueTask.FromResult(input), clock)
            .CollectAsync(default);
        check(aggregate.Observations.All(r => r.Field != "markerMetadataState"), "Supplied batches default to aggregate-only evidence");
        input = input with { PortableMarkerBatch = batch with { Markers =
            [new(first, PortableMarkerState.Present), new(Guid.NewGuid(), PortableMarkerState.AccessDenied),
             new(Guid.NewGuid(), PortableMarkerState.Unsupported), new(Guid.NewGuid(), PortableMarkerState.NotCollected)] } };
        rows = (await collector.CollectAsync(default)).Observations;
        check(rows.Any(r => r is { Field: "portableMarkerCount", Value: null, ValueStatus: "Unresolved" }) &&
            rows.Any(r => r is { Field: "observedPresentMarkerCount", Value: 1 }) &&
            rows.Any(r => r is { Field: "deniedMarkerCount", Value: 1 }) &&
            rows.Any(r => r is { Field: "unsupportedMarkerCount", Value: 1 }) &&
            rows.Any(r => r is { Field: "uncollectedMarkerCount", Value: 1 }),
            "Incomplete evidence retains observed counts without claiming a complete count");
        foreach (var (invalid, status) in new[]
        {
            (batch with { Markers = [new(first, PortableMarkerState.Present), new(first, PortableMarkerState.Missing)] }, "Ambiguous"),
            (batch with { Markers = [new(Guid.Empty, PortableMarkerState.Present)] }, "InvalidEvidence"),
            (batch with { Markers = [new(first, (PortableMarkerState)99)] }, "InvalidEvidence"),
            (batch with { Markers = [] }, "InvalidEvidence"),
            (batch with { Markers = null! }, "InvalidEvidence"),
            (batch with { Snapshot = Guid.NewGuid() }, "ScopeMismatch"),
            (batch with { CapturedAt = now.AddTicks(1) }, "OutsideCaptureWindow"),
            (batch with { Markers = new SuppliedPortableMarker[8193] }, "LimitExceeded")
        })
        {
            input = input with { PortableMarkerBatch = invalid };
            rows = (await collector.CollectAsync(default)).Observations;
            check(rows.Any(r => r is { Field: "portableMarkerCount", Value: null } && r.ValueStatus == status) &&
                rows.Any(r => r is { Field: "observedInstalledPackageCount", Value: 2 }) &&
                rows.Where(r => r.Entity == "software.approvedPortableMarkers" && r.Field != "evidenceCoverage")
                    .All(r => r.Value is null) && rows.All(r => r.Field != "markerMetadataState"),
                "Invalid marker batch preserves independent installed package evidence");
        }
        input = input with { PortableMarkerBatch = batch, PortableMarkers =
            new(scope, snapshot, now, SuppliedInventoryCountCoverage.Observed, 1) };
        rows = (await collector.CollectAsync(default)).Observations;
        check(rows.Any(r => r is { Field: "portableMarkerCount", Value: null, ValueStatus: "Ambiguous" }),
            "Competing marker count sources are not silently reconciled");
        input = input with { PortableMarkers = null };
        var scan = await new Scanner(new CollectorRegistry([collector]), clock)
            .ScanAsync("fixture-machine", "custom", [collector.Descriptor], default);
        check(!JsonSerializer.Serialize(scan, ReportWriter.Json).Contains(first.ToString(), StringComparison.OrdinalIgnoreCase),
            "Internal marker references are not exported");
    }

    private sealed class SoftwareFixtureClock(DateTimeOffset utc) : TimeProvider
    {
        public DateTimeOffset Utc { get; set; } = utc;
        public override DateTimeOffset GetUtcNow() => Utc;
    }

    private static async Task CheckNativeFeatureInventoryAsync(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero);
        var clock = new SoftwareFixtureClock(now);
        var baseline = new WindowsSoftwareCollector(() => true, () => []);
        int reads = 0;
        IEnumerable<object?> Read(CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            reads++;
            return new object?[] { 1u, 2, 3u, 4, null, "invalid", 0 };
        }
        var approved = new ApprovedWindowsFeatureCollector(baseline, now.AddMinutes(-1), now.AddMinutes(1), clock, Read);
        var result = await approved.CollectAsync(default);
        check(result.Observations.Any(row => row is { Field: "enabledFeatureCount", Value: 1 }) &&
            result.Observations.Any(row => row is { Field: "disabledFeatureCount", Value: 1 }) &&
            result.Observations.Any(row => row is { Field: "absentFeatureCount", Value: 1 }) &&
            result.Observations.Any(row => row is { Field: "unknownFeatureStateCount", Value: 4 }) &&
            result.Observations.Any(row => row is { Field: "sampledFeatureCount", Value: 7 }) &&
            result.Observations.Any(row => row.Field == "sameDisplayLabelCrossViewCandidateGroups"),
            "Native feature projection distinguishes states while preserving ordinary software evidence");
        var denied = await new ApprovedWindowsFeatureCollector(baseline, now.AddMinutes(-1), now.AddMinutes(1), clock,
            _ => throw new UnauthorizedAccessException()).CollectAsync(default);
        check(denied.Observations.Any(row => row is { Field: "enabledFeatureCount", Value: null, ValueStatus: "NotAccessible" }),
            "Access denial is not an empty feature inventory");
        var empty = await new ApprovedWindowsFeatureCollector(baseline, now.AddMinutes(-1), now.AddMinutes(1), clock,
            _ => []).CollectAsync(default);
        check(empty.Observations.Any(row => row is { Field: "enabledFeatureCount", Value: 0, ValueStatus: "Present" }),
            "A complete empty provider sample is distinct from denial");
        var selectedFeatures = new ApprovedWindowsFeatureCollector(baseline, now, now.AddMinutes(2), clock, _ =>
        [
            new ApprovedWindowsFeatureCollector.FeatureRow("IIS-WebServerRole", 1u),
            new ApprovedWindowsFeatureCollector.FeatureRow("iis-webserverrole", 1),
            new ApprovedWindowsFeatureCollector.FeatureRow("NetFx3", 2),
            new ApprovedWindowsFeatureCollector.FeatureRow("NetFx3", 3),
            new ApprovedWindowsFeatureCollector.FeatureRow("NetFx3", 2),
            new ApprovedWindowsFeatureCollector.FeatureRow("VirtualMachinePlatform", 4),
            new ApprovedWindowsFeatureCollector.FeatureRow("SyntheticCustomFeature", 1)
        ]);
        var selectedRows = (await selectedFeatures.CollectAsync(default)).Observations;
        check(selectedRows.Any(o => o is { Field: "iisWebServerRoleState", Value: "Enabled" }) &&
            selectedRows.Any(o => o is { Field: "dotNetFramework35State", Value: "ConflictingRows" }) &&
            selectedRows.Any(o => o is { Field: "windowsSubsystemForLinuxState", Value: "NotInSource" }) &&
            selectedRows.Any(o => o is { Field: "virtualMachinePlatformState", Value: "Unknown" }) &&
            selectedRows.All(o => !o.Field.Contains("SyntheticCustomFeature", StringComparison.Ordinal)),
            "Only fixed known feature states leave the provider; missing, unknown and conflicting rows remain distinct");
        var incompleteIdentity = await new ApprovedWindowsFeatureCollector(baseline, now, now.AddMinutes(2), clock, _ =>
        [
            new ApprovedWindowsFeatureCollector.FeatureRow("IIS-WebServerRole", 1),
            new ApprovedWindowsFeatureCollector.FeatureRow(null, 2),
            new ApprovedWindowsFeatureCollector.FeatureRow("  ", 9)
        ]).CollectAsync(default);
        check(incompleteIdentity.Observations.Any(o => o is { Field: "featureCoverage", Value: "CompleteSourceSample" }) &&
            incompleteIdentity.Observations.Any(o => o is { Field: "unidentifiedFeatureRowCount", Value: 2, ValueStatus: "Present" }) &&
            incompleteIdentity.Observations.Any(o => o is { Field: "disabledFeatureCount", Value: 1, ValueStatus: "Present" }) &&
            incompleteIdentity.Observations.Any(o => o is { Field: "iisWebServerRoleState", Value: "Enabled", ValueStatus: "Present" }) &&
            incompleteIdentity.Observations.Any(o => o is { Field: "dotNetFramework35State", Value: null, ValueStatus: "Unresolved" }),
            "A complete enumeration with missing names preserves state totals, not a false absence for selected features.");
        var exceeded = ApprovedWindowsFeatureCollector.Count(Enumerable.Repeat<object?>(1, 8193), default, () => true);
        check(exceeded is { Coverage: "LimitExceeded", Enabled: 8192, Total: 8192 } &&
            ApprovedWindowsFeatureCollector.Count(Enumerable.Repeat<object?>(1, 8192), default, () => true)
                is { Coverage: "CompleteSourceSample", Enabled: 8192, Total: 8192 },
            "A hard row ceiling preserves accepted evidence and distinguishes exact from exceeded capacity.");
        IEnumerable<object?> LimitedFeatureRows()
        {
            yield return new ApprovedWindowsFeatureCollector.FeatureRow("IIS-WebServerRole", 1);
            foreach (var row in Enumerable.Repeat<object?>(2, 8191)) yield return row;
            yield return new ApprovedWindowsFeatureCollector.FeatureRow("NetFx3", 1);
        }
        var capped = await new ApprovedWindowsFeatureCollector(baseline, now, now.AddMinutes(2), clock,
            _ => LimitedFeatureRows()).CollectAsync(default);
        check(capped.Status == RunStatus.Partial &&
            capped.Observations.Any(o => o is { Field: "featureCoverage", Value: "LimitExceeded" }) &&
            capped.Observations.Any(o => o is { Field: "sampledFeatureCount", Value: 8192, ValueStatus: "Partial" }) &&
            capped.Observations.Any(o => o is { Field: "iisWebServerRoleState", Value: "Enabled", ValueStatus: "Partial" }) &&
            capped.Observations.Any(o => o is { Field: "dotNetFramework35State", Value: null, ValueStatus: "Unresolved" }),
            "The bounded feature sample is retained without claiming an unobserved feature is absent or including the lookahead.");
        IEnumerable<object?> InterruptedFeatures(Exception failure)
        {
            yield return new ApprovedWindowsFeatureCollector.FeatureRow("IIS-WebServerRole", 1);
            throw failure;
        }
        var interrupted = await new ApprovedWindowsFeatureCollector(baseline, now, now.AddMinutes(2), clock,
            _ => InterruptedFeatures(new UnauthorizedAccessException())).CollectAsync(default);
        check(interrupted.Status == RunStatus.Partial &&
            interrupted.Observations.Any(o => o is { Field: "featureCoverage", Value: "InterruptedAccessDenied" }) &&
            interrupted.Observations.Any(o => o is { Field: "sampledFeatureCount", Value: 1, ValueStatus: "Partial" }) &&
            interrupted.Observations.Any(o => o is { Field: "iisWebServerRoleState", Value: "Enabled", ValueStatus: "Partial" }) &&
            interrupted.Observations.Any(o => o is { Field: "dotNetFramework35State", Value: null, ValueStatus: "Unresolved" }) &&
            ApprovedWindowsFeatureCollector.Count(InterruptedFeatures(new IOException()), default, () => true)
                is { Coverage: "InterruptedUnavailable", Total: 1 },
            "An interrupted source retains in-scope observations without claiming a complete inventory.");
        var refused = await new ApprovedWindowsFeatureCollector(baseline, now.AddMinutes(-2), now, clock, Read).CollectAsync(default);
        check(reads == 1 && refused.Observations.Any(row => row is { Field: "featureCoverage", Value: "OutsideApprovalWindow" }),
            "Expired approval does not invoke feature provider");
        var liveClock = new SoftwareFixtureClock(now);
        var expires = now.AddMinutes(2);
        int readsBeforeRegistry = 0;
        var slowDeniedRegistry = new SoftwareProbe(_ =>
        {
            liveClock.Utc = expires;
            return new(RunStatus.AccessDenied, "Registry denied.", [], "RegistryAccessDenied");
        });
        var independent = new ApprovedWindowsFeatureCollector(slowDeniedRegistry, now, expires, liveClock, _ =>
        {
            readsBeforeRegistry++;
            return [new ApprovedWindowsFeatureCollector.FeatureRow("IIS-WebServerRole", 1)];
        });
        var retained = await independent.CollectAsync(default);
        check(retained.Status == RunStatus.Partial && retained.ErrorCode == "RegistryAccessDenied" &&
            retained.Observations.Any(o => o is { Field: "iisWebServerRoleState", Value: "Enabled" }),
            "The feature sample taken before registry collection survives independent registry denial.");
        var expiredAgain = await independent.CollectAsync(default);
        check(readsBeforeRegistry == 1 && expiredAgain.Status == RunStatus.AccessDenied &&
            expiredAgain.Observations.Any(o => o is { Field: "featureCoverage", Value: "OutsideApprovalWindow" }) &&
            expiredAgain.Observations.Any(o => o is { Field: "iisWebServerRoleState", Value: null }),
            "Reusing an expired collector never renews authorization or fills a missing feature value.");
    }

    private static async Task CheckAppxInventoryAsync(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero);
        var clock = new SoftwareFixtureClock(now);
        var baseline = new WindowsSoftwareCollector(() => true, () => []);
        check(ApprovedAppxPackageCollector.ParseResult("8192\r\n") is { Coverage: "Observed", Count: 8192 } &&
            ApprovedAppxPackageCollector.ParseResult("8193") is { Coverage: "LimitExceeded", Count: null } &&
            ApprovedAppxPackageCollector.ParseResult("0\nother") is { Coverage: "Unavailable", Count: null },
            "AppX only accepts a bounded scalar, never extra output");
        foreach (var (fixture, status, expectedCount) in new (string, string, int?)[]
        {
            ("0", "Present", 0), ("42", "Present", 42), ("AccessDenied", "NotAccessible", null),
            ("Unsupported", "NotSupported", null), ("Unavailable", "Unresolved", null)
        })
        {
            var collector = new ApprovedAppxPackageCollector(baseline, now, clock,
                _ => Task.FromResult(ApprovedAppxPackageCollector.ParseResult(fixture)));
            var scan = await collector.CollectAsync(default);
            check(scan.Observations.Any(o => o.Field == "sameDisplayLabelCrossViewCandidateGroups") &&
                scan.Observations.Any(o => o.Field == "registeredPackageCount" &&
                    o.ValueStatus == status && object.Equals(o.Value, expectedCount)),
                "AppX preserves ordinary evidence and distinguishes coverage from observed zero");
        }
        var breakdown = new ApprovedAppxPackageCollector(baseline, now, clock,
            _ => Task.FromResult(ApprovedAppxPackageCollector.ParseResult("21:1:2:3:4:5:6")));
        var breakdownRows = (await breakdown.CollectAsync(default)).Observations;
        string[] expectedFields = ["X86", "X64", "Arm", "Arm64", "Neutral", "OtherArchitecture"];
        check(expectedFields.Select((key, index) => breakdownRows.Any(o =>
                o.Field == $"registered{key}PackageCount" && object.Equals(o.Value, index + 1))).All(found => found),
            "AppX reports each architecture bucket without package identities");
        check(ApprovedAppxPackageCollector.ParseResult("0:0:0:0:0:0:0") is { Count: 0, Architectures: not null } &&
            ApprovedAppxPackageCollector.ParseResult("2:0:0:0:0:0:1") is { Coverage: "Unavailable", Architectures: null } &&
            ApprovedAppxPackageCollector.ParseResult("8193:8193:0:0:0:0:0") is { Coverage: "LimitExceeded", Count: null },
            "AppX preserves a valid zero but rejects inconsistent and over-budget architecture evidence");
        var families = new ApprovedAppxPackageCollector(baseline, now, clock,
            _ => Task.FromResult(ApprovedAppxPackageCollector.ParseResult("21:1:2:3:4:5:6:2:0:1")));
        var familyRows = (await families.CollectAsync(default)).Observations;
        check(familyRows.Any(o => o is { Field: "calculatorAppxRegistrationCount", Value: 2 }) &&
            familyRows.Any(o => o is { Field: "storeAppxRegistrationCount", Value: 0 }) &&
            familyRows.Any(o => o is { Field: "notepadAppxRegistrationCount", Value: 1 }) &&
            !JsonSerializer.Serialize(familyRows).Contains("8wekyb3d8bbwe", StringComparison.Ordinal),
            "The fixed inbox families preserve observed zero and do not export package identities");
        check(ApprovedAppxPackageCollector.ParseResult("2:2:0:0:0:0:0:2:1:0") is
            { Coverage: "Unavailable", InboxFamilies: null } &&
            ApprovedAppxPackageCollector.ParseResult("2:2:0:0:0:0:0").InboxFamilies is null,
            "An inconsistent subset is rejected and historical counters do not imply observed zero");
        var featureBaseline = new ApprovedWindowsFeatureCollector(baseline, now, now.AddMinutes(2), clock, _ => [1]);
        var combined = new ApprovedAppxPackageCollector(featureBaseline, now, clock,
            _ => Task.FromResult(ApprovedAppxPackageCollector.ParseResult("AccessDenied")));
        var combinedRows = (await combined.CollectAsync(default)).Observations;
        check(combinedRows.Count(o => o.Field == "sameDisplayLabelCrossViewCandidateGroups") == 1 &&
            combinedRows.Any(o => o is { Field: "enabledFeatureCount", Value: 1 }) &&
            combinedRows.Any(o => o is { Field: "registeredPackageCount", ValueStatus: "NotAccessible" }),
            "The same scan preserves registry and feature evidence even when AppX is denied");
        var positive = new ApprovedAppxPackageCollector(featureBaseline, now, clock,
            _ => Task.FromResult(ApprovedAppxPackageCollector.ParseResult("1:1:0:0:0:0:0:1:0:0")));
        var positiveRows = (await positive.CollectAsync(default)).Observations;
        check(positiveRows.Count(o => o.Field == "sameDisplayLabelCrossViewCandidateGroups") == 1 &&
            positiveRows.Any(o => o is { Field: "enabledFeatureCount", Value: 1 }) &&
            positiveRows.Any(o => o is { Field: "registeredX86PackageCount", Value: 1 }) &&
            positiveRows.Any(o => o is { Field: "calculatorAppxRegistrationCount", Value: 1 }),
            "The same scan preserves the independent feature and AppX inventories with one baseline registry pass");
        int reads = 0;
        var refused = new ApprovedAppxPackageCollector(baseline, now.AddMinutes(-2), clock, _ =>
        {
            reads++;
            return Task.FromResult(new ApprovedAppxPackageCollector.Result("Observed", 0));
        });
        var expired = await refused.CollectAsync(default);
        check(reads == 0 && expired.Observations.Any(o => o is { Field: "packageCoverage", Value: "OutsideApprovalWindow" }),
            "The expired AppX scope never starts a query");
        var fixtureClock = new SoftwareFixtureClock(now);
        var expires = now.AddMinutes(2);
        var deniedBaseline = new SoftwareProbe(_ =>
        {
            fixtureClock.Utc = expires;
            return new(RunStatus.AccessDenied, "Baseline denied.", [], "RegistryAccessDenied");
        });
        var independent = new ApprovedAppxPackageCollector(deniedBaseline, now, fixtureClock, _ =>
        {
            reads++;
            return Task.FromResult(new ApprovedAppxPackageCollector.Result("Observed", 0));
        });
        var retained = await independent.CollectAsync(default);
        check(retained.Status == RunStatus.Partial && retained.ErrorCode == "RegistryAccessDenied" &&
            retained.Observations.Any(o => o is { Field: "registeredPackageCount", Value: 0, ValueStatus: "Present" }),
            "The valid AppX sample predates baseline expiry and preserves verified zero under baseline denial.");
        var expiredAgain = await independent.CollectAsync(default);
        check(reads == 1 && expiredAgain.Status == RunStatus.AccessDenied &&
            expiredAgain.Observations.Any(o => o is { Field: "packageCoverage", Value: "OutsideApprovalWindow" }),
            "The original AppX window cannot be renewed by retrying the combined collector.");
        fixtureClock.Utc = now;
        var late = new ApprovedAppxPackageCollector(deniedBaseline, now, fixtureClock, _ =>
        {
            fixtureClock.Utc = expires;
            return Task.FromResult(new ApprovedAppxPackageCollector.Result("Observed", 1));
        });
        var lateResult = await late.CollectAsync(default);
        check(lateResult.Observations.Any(o => o is { Field: "registeredPackageCount", Value: null, ValueStatus: "NotCollected" }),
            "AppX evidence captured at expiry is not retained.");
        fixtureClock.Utc = now;
        var interrupted = new ApprovedAppxPackageCollector(deniedBaseline, now, fixtureClock,
            _ => Task.FromException<ApprovedAppxPackageCollector.Result>(new OperationCanceledException()));
        var interruptedResult = await interrupted.CollectAsync(default);
        check(interruptedResult.Status == RunStatus.AccessDenied && interruptedResult.ErrorCode == "RegistryAccessDenied" &&
            interruptedResult.Observations.Any(o => o is { Field: "packageCoverage", Value: "QueryInterrupted" }) &&
            interruptedResult.Observations.Any(o => o is { Field: "registeredPackageCount", Value: null, ValueStatus: "Unresolved" }),
            "An independently interrupted AppX provider is not a timeout or a known zero and does not change baseline denial.");

        fixtureClock.Utc = now;
        using var callerCancellation = new CancellationTokenSource();
        var callerCancelled = new ApprovedAppxPackageCollector(deniedBaseline, now, fixtureClock, linked =>
        {
            callerCancellation.Cancel();
            return Task.FromCanceled<ApprovedAppxPackageCollector.Result>(linked);
        });
        bool propagated = false;
        try { await callerCancelled.CollectAsync(callerCancellation.Token); }
        catch (OperationCanceledException) { propagated = true; }
        check(propagated && fixtureClock.Utc == now,
            "Caller cancellation propagates without starting baseline collection or publishing interruption evidence.");
        foreach (int seconds in new[] { ApprovedAppxPackageCollector.MaximumSeconds - 1, ApprovedAppxPackageCollector.MaximumSeconds })
        {
            fixtureClock.Utc = now;
            var nearDeadline = new ApprovedAppxPackageCollector(deniedBaseline, now, fixtureClock, _ =>
            {
                fixtureClock.Utc = now.AddSeconds(seconds);
                return Task.FromResult(new ApprovedAppxPackageCollector.Result("Observed", 0,
                    new ApprovedAppxPackageCollector.ArchitectureCounts(0, 0, 0, 0, 0, 0),
                    new ApprovedAppxPackageCollector.InboxFamilyCounts(0, 0, 0)));
            });
            var atDeadline = await nearDeadline.CollectAsync(default);
            bool inside = seconds < ApprovedAppxPackageCollector.MaximumSeconds;
            check(atDeadline.Observations.Any(o => o.Field == "packageCoverage" &&
                    Equals(o.Value, inside ? "Observed" : "TimedOut")) &&
                atDeadline.Observations.Any(o => o.Field == "registeredPackageCount" &&
                    Equals(o.Value, inside ? (object)0 : null)) &&
                atDeadline.Observations.Any(o => o.Field == "registeredX64PackageCount") == inside &&
                atDeadline.Observations.Any(o => o.Field == "calculatorAppxRegistrationCount") == inside &&
                atDeadline.ErrorCode == "RegistryAccessDenied",
                "Only a timely AppX sample contributes counts, even when cancellation is delayed.");
        }
    }

    private sealed class SoftwareProbe(Func<CancellationToken, Collection> collect) : EMI.Abstractions.ICollector
    {
        public CollectorDescriptor Descriptor { get; } = new("08", "Installed software");
        public Task<Collection> CollectAsync(CancellationToken token) => Task.FromResult(collect(token));
    }

    private static async Task CheckIndependentPortableTimingAsync(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 13, 0, 0, 0, TimeSpan.Zero);
        var clock = new SoftwareFixtureClock(now);
        var scope = Guid.NewGuid();
        var snapshot = Guid.NewGuid();
        var expires = now.AddMinutes(2);
        var approval = new ApprovedSoftwareInventoryScope(scope, snapshot, now, expires,
            ApprovedSoftwareInventorySources.PortableMarkers);
        var portable = new ScopedSoftwareInventoryCollector(approval, (_, _) =>
            ValueTask.FromResult(new SuppliedSoftwareInventoryInputs(PortableMarkerBatch:
                new(scope, snapshot, clock.GetUtcNow(), [new(Guid.NewGuid(), PortableMarkerState.Present)]))),
            clock, reportPortableMarkerSlots: true);
        var deniedRegistry = new SoftwareProbe(_ =>
        {
            clock.Utc = expires;
            return new(RunStatus.AccessDenied, "Registry unavailable for this token.", [], "RegistryAccessDenied");
        });
        var combined = ScopedPortableSoftwareScan.Combine(deniedRegistry, portable);
        var report = await combined.CollectAsync(default);
        check(report.Status == RunStatus.Partial && report.ErrorCode == "RegistryAccessDenied" &&
            report.Coverage.Contains("Registry: AccessDenied", StringComparison.Ordinal) &&
            report.Observations.Any(o => o is { Field: "markerMetadataState", Value: "Present" }),
            "The exact marker uses its original grant before slow registry collection and survives registry denial.");
        var expired = await combined.CollectAsync(default);
        check(expired.Status == RunStatus.AccessDenied && expired.Observations.Count == 0 &&
            expired.Coverage.Contains("Approved portable markers: Skipped", StringComparison.Ordinal),
            "An expired original grant cannot be renewed by starting the combined collector again.");
    }

    internal static async Task RunAsync(Action<bool, string> check)
    {
        CheckSuppliedArchitecture(check);
        await CheckScopedSoftwareInventoryAsync(check);
        await CheckNativeFeatureInventoryAsync(check);
        await CheckAppxInventoryAsync(check);
        await CheckSoftwareCoverageAsync(check);
        await CheckPortableMarkerBatchAsync(check);
        await CheckIndependentPortableTimingAsync(check);
        var collector = new WindowsSoftwareCollector(() => true, () =>
        [
            new RegistrySource("machine", _ =>
            [
                new Registration("id", "Product", "1.0", "Vendor",
                    DeclaredDate: WindowsSoftwareCollector.NormalizeRegistrationDate("20240229")),
                new Registration("unnamed", null, null, null),
                new Registration("denied", null, null, null, "NotAccessible"),
                new Registration("denied-name", null, null, null,
                    DisplayNameReadStatus: WindowsSoftwareCollector.DisplayTextFailure.NotAccessible),
                new Registration("bad-name", null, null, null,
                    DisplayNameReadStatus: WindowsSoftwareCollector.DisplayTextFailure.Unresolved)
            ]),
            new RegistrySource("unreadable", _ => throw new UnauthorizedAccessException()),
            new RegistrySource("current-user", _ => [new Registration("id", "Product", null, null)])
        ]);
        var result = await collector.CollectAsync(default);
        Observation Find(string entity, string field) =>
            result.Observations.Single(item => item.Entity == entity && item.Field == field);

        check(result.Status == RunStatus.Partial && Find(@"machine\id", "displayVersion") is
            { Value: "1.0", EvidenceType: "Configured" } && Find(@"current-user\id", "displayVersion").ValueStatus == "Missing",
            "Identical key names in distinct scopes retain independent evidence");
        check(result.Observations.All(item => item.Entity != @"machine\unnamed") &&
            Find("machine", "readableSoftwareCount").Value is 1,
            "Unnamed registrations do not become installed software");
        check(Find(@"machine\denied", "registration").ValueStatus == "NotAccessible" &&
            Find("unreadable", "sourceReadable").ValueStatus == "NotAccessible" &&
            Find("current-user", "readableSoftwareCount").Value is 1,
            "A denial is distinct from an empty source and does not stop independent scopes");

        check(Find("machine", "registrationSampleCoverage").Value is "Partial" &&
            Find("machine", "sampledRegistrations") is { Value: 5, Unit: "count", EvidenceType: "Inferred" } &&
            Find("machine", "unavailableRegistrations").Value is 3 && Find("machine", "unnamedRegistrations").Value is 1 &&
            Find("machine", "accessDeniedRegistrationCount") is { Value: 2, ValueStatus: "Partial" } &&
            Find("machine", "otherUnavailableRegistrationCount") is { Value: 1, ValueStatus: "Partial" } &&
            Find("unreadable", "accessDeniedRegistrationCount") is { Value: null, ValueStatus: "NotAccessible" } &&
            Find("current-user", "accessDeniedRegistrationCount") is { Value: 0, ValueStatus: "Present" } &&
            Find("current-user", "registrationSampleCoverage").Value is "Complete" &&
            Find("current-user", "sampledRegistrations").Value is 1 &&
            Find("unreadable", "sampledRegistrations") is { Value: null, ValueStatus: "NotAccessible" },
            "Registry views expose independent bounded registration counts without assuming an unreadable scope is empty");

        check(Find(@"machine\id", "registeredInstallDate") is
                { Value: "2024-02-29", ValueStatus: "Present", EvidenceType: "Configured",
                    Source: @"machine\id\InstallDate" } &&
            Find(@"current-user\id", "registeredInstallDate") is { Value: null, ValueStatus: "Missing" } &&
            Find(@"current-user\id", "publisher").ValueStatus == "Missing",
            "A declared calendar date has independent coverage and no inferred time or timezone");
        check(new[] { "20230229", "1405/09/21", " 20260101", "202601011", "２０２６０１０１", "2026\0\0\0\0" }
                .All(value => WindowsSoftwareCollector.NormalizeRegistrationDate(value) is
                    { IsoDate: null, Status: "Unresolved" }),
            "Malformed, oversized, ambiguous and non-ASCII registration dates are never echoed");

        var scopeCoverage = await new WindowsSoftwareCollector(() => true, () =>
        [
            new RegistrySource("machine64", _ => [new Registration("same", "Fixture", "1.0", null)], WindowsSoftwareCollector.RegistrationScope.Machine),
            new RegistrySource("machine32", _ => [new Registration("same", "Fixture", " ", null)], WindowsSoftwareCollector.RegistrationScope.Machine),
            new RegistrySource("machine-denied", _ => throw new UnauthorizedAccessException(), WindowsSoftwareCollector.RegistrationScope.Machine),
            new RegistrySource("user-denied", _ => throw new UnauthorizedAccessException(), WindowsSoftwareCollector.RegistrationScope.CurrentUser)
        ]).CollectAsync(default);
        Observation ScopeField(string scope, string field) =>
            scopeCoverage.Observations.Single(item => item.Entity == scope && item.Field == field);
        check(ScopeField("software:machine", "sampledVersionCoverage").Value is "Partial" &&
            ScopeField("software:machine", "sampledRegistrationsWithVersion") is { Value: 1, ValueStatus: "Partial" } &&
            ScopeField("software:machine", "sampledRegistrationsWithoutUsableVersion") is { Value: 1, ValueStatus: "Partial" },
            "Machine coverage sums sampled registration rows across views, preserving inaccessible view evidence");
        check(ScopeField("software:currentUser", "sampledVersionCoverage").Value is "NotAccessible" &&
            ScopeField("software:currentUser", "sampledRegistrationsWithVersion") is { Value: null, ValueStatus: "NotAccessible" },
            "An inaccessible user scope is not reported as zero installations");

        static IEnumerable<Registration> Interrupted(bool denied = false)
        {
            yield return new Registration("before-error", "Fixture", "1.0", null);
            if (denied) throw new UnauthorizedAccessException("Synthetic denial after evidence");
            throw new IOException("Synthetic read failure");
        }
        var registryOutcomes = await new WindowsSoftwareCollector(() => true, () =>
        [
            new RegistrySource("empty", _ => [], WindowsSoftwareCollector.RegistrationScope.Machine),
            new RegistrySource("denied", _ => throw new UnauthorizedAccessException(), WindowsSoftwareCollector.RegistrationScope.Machine),
            new RegistrySource("io-error", _ => throw new IOException(), WindowsSoftwareCollector.RegistrationScope.CurrentUser),
            new RegistrySource("user-interrupted", _ => Interrupted(denied: true), WindowsSoftwareCollector.RegistrationScope.CurrentUser),
            new RegistrySource("interrupted", _ => Interrupted(), WindowsSoftwareCollector.RegistrationScope.Machine)
        ]).CollectAsync(default);
        Observation Outcome(string entity, string field) =>
            registryOutcomes.Observations.Single(item => item.Entity == entity && item.Field == field);
        check(Outcome("empty", "readableSoftwareCount") is { Value: 0, ValueStatus: "Present" } &&
            Outcome("denied", "readableSoftwareCount") is { Value: null, ValueStatus: "NotAccessible" } &&
            Outcome("denied", "registryViewOutcome").Value is "AccessDenied" &&
            Outcome("io-error", "readableSoftwareCount") is { Value: null, ValueStatus: "Unresolved" } &&
            Outcome("io-error", "registryViewOutcome").Value is "ReadError" &&
            Outcome("software:currentUser", "sampledVersionCoverage").Value is "Partial",
            "A completed empty view, access denial and a provider failure have distinct provenance");
        check(Outcome("interrupted", "readableSoftwareCount") is { Value: 1, ValueStatus: "Partial" } &&
            Outcome("interrupted", "entryLimitReached") is { Value: null, ValueStatus: "Unresolved" } &&
            Outcome("interrupted", "registryViewOutcome").Value is "ReadError" &&
            Outcome("software:machine", "sampledRegistrationsWithVersion") is { Value: 1, ValueStatus: "Partial" },
            "An interrupted view preserves partial observations but never claims the limit was not reached");
        check(Outcome("software:machine", "registryViewCount").Value is 3 &&
            Outcome("software:machine", "registryCompleteViewCount").Value is 1 &&
            Outcome("software:machine", "registryIncompleteViewCount").Value is 1 &&
            Outcome("software:machine", "registryDeniedBeforeEvidenceViewCount").Value is 1 &&
            Outcome("software:machine", "registryReadErrorBeforeEvidenceViewCount").Value is 0 &&
            Outcome("software:machine", "registryReadErrorAfterEvidenceViewCount").Value is 1 &&
            Outcome("software:machine", "registryDeniedAfterEvidenceViewCount").Value is 0 &&
            Outcome("software:currentUser", "registryDeniedAfterEvidenceViewCount").Value is 1 &&
            Outcome("software:currentUser", "registryReadErrorAfterEvidenceViewCount").Value is 0 &&
            Outcome("software:currentUser", "sampledRegistrationsWithVersion") is { Value: 1, ValueStatus: "Partial" } &&
            Outcome("software:currentUser", "registryReadErrorBeforeEvidenceViewCount").Value is 1 &&
            Outcome("software:currentUser", "registryCompleteViewCount").Value is 0,
            "Machine and current-user coverage distinguish denied, interrupted, empty-complete and unreadable views.");

        var unopened = await new WindowsSoftwareCollector(() => true, () =>
        [
            new RegistrySource("unopened", _ => [new Registration("", null, null, null, SourceNotOpened: true)],
                WindowsSoftwareCollector.RegistrationScope.CurrentUser),
            new RegistrySource("readable-empty", _ => [], WindowsSoftwareCollector.RegistrationScope.Machine)
        ]).CollectAsync(default);
        check(unopened.Observations.Any(o => o is { Entity: "unopened", Field: "registryViewOutcome", Value: "SourceKeyNotOpened" }) &&
            unopened.Observations.Any(o => o is { Entity: "unopened", Field: "readableSoftwareCount", Value: null, ValueStatus: "NotCollected" }) &&
            unopened.Observations.Any(o => o is { Entity: "readable-empty", Field: "readableSoftwareCount", Value: 0, ValueStatus: "Present" }) &&
            unopened.Observations.Any(o => o is { Entity: "software:currentUser", Field: "sampledRegistrationsWithVersion", Value: null, ValueStatus: "NotCollected" }) &&
            unopened.Observations.Any(o => o is { Field: "sameDisplayLabelCrossViewCandidateGroups", Value: null, ValueStatus: "Unresolved" }),
            "An unopened view contributes neither a zero count nor a readable view to cross-view comparison");
        check(unopened.Observations.Any(o => o is { Entity: "software:currentUser", Field: "registryNotOpenedViewCount", Value: 1 }) &&
            unopened.Observations.Any(o => o is { Entity: "software:machine", Field: "registryCompleteViewCount", Value: 1 }),
            "The grouped projection counts an unopened key separately from a completed empty view.");

        var atLimit = new string('x', 4096) + "\0";
        check(WindowsSoftwareCollector.DecodeDisplayText(0, 8194, atLimit) is string { Length: 4096 } &&
            WindowsSoftwareCollector.DecodeDisplayText(0, 2, "\0") is "" &&
            WindowsSoftwareCollector.DecodeDisplayText(0, 8, "%A%\0") is "%A%",
            "A bounded registry display read preserves exact, empty or unexpanded text");
        check(WindowsSoftwareCollector.DecodeDisplayText(2, 0, []) is null &&
            WindowsSoftwareCollector.DecodeDisplayText(5, 0, []) is WindowsSoftwareCollector.DisplayTextFailure.NotAccessible &&
            WindowsSoftwareCollector.DecodeDisplayText(234, 9000, []) is WindowsSoftwareCollector.DisplayTextFailure.Unresolved &&
            WindowsSoftwareCollector.DecodeDisplayText(0, 8196, atLimit + "\0") is WindowsSoftwareCollector.DisplayTextFailure.Unresolved &&
            WindowsSoftwareCollector.DecodeDisplayText(0, 3, "a\0") is WindowsSoftwareCollector.DisplayTextFailure.Unresolved &&
            WindowsSoftwareCollector.DecodeDisplayText(0, 6, "a\0b") is WindowsSoftwareCollector.DisplayTextFailure.Unresolved &&
            WindowsSoftwareCollector.DecodeDisplayText(0, 8, "a\0b\0") is WindowsSoftwareCollector.DisplayTextFailure.Unresolved,
            "Missing, denied and malformed registry display values are not copied as software text");

        var displayFailures = await new WindowsSoftwareCollector(() => true, () =>
        [
            new RegistrySource("display-failures", _ =>
            [
                new Registration("no-label", null, null, null,
                    DisplayNameReadStatus: WindowsSoftwareCollector.DisplayTextFailure.NotAccessible),
                new Registration("with-label", "Fixture", WindowsSoftwareCollector.DisplayTextFailure.Unresolved,
                    WindowsSoftwareCollector.DisplayTextFailure.NotAccessible)
            ])
        ]).CollectAsync(default);
        check(displayFailures.Observations.Any(o => o is { Field: "displayName", Value: null, ValueStatus: "NotAccessible" }) &&
            displayFailures.Observations.Any(o => o is { Field: "displayVersion", Value: null, ValueStatus: "Unresolved" }) &&
            displayFailures.Observations.Any(o => o is { Field: "publisher", Value: null, ValueStatus: "NotAccessible" }) &&
            displayFailures.Observations.Any(o => o is { Field: "readableSoftwareCount", Value: 1, ValueStatus: "Partial" }),
            "Display-field read errors remain attributed without turning an unavailable name into an installation");

        var fieldTypes = await new WindowsSoftwareCollector(() => true, () =>
        [
            new RegistrySource("types", _ =>
            [
                new Registration("missing", "fixture", null, null),
                new Registration("wrong", "fixture", 123, new[] { "must not appear" }),
                new Registration("blank", "fixture", "", " "),
                new Registration("text", "fixture", "2.0", "Example")
            ])
        ]).CollectAsync(default);
        Observation FieldType(string key, string field) =>
            fieldTypes.Observations.Single(item => item.Entity == @"types\" + key && item.Field == field);
        check(FieldType("missing", "displayVersion") is { Value: null, ValueStatus: "Missing" } &&
            FieldType("wrong", "displayVersion") is { Value: null, ValueStatus: "Unresolved" } &&
            FieldType("wrong", "publisher") is { Value: null, ValueStatus: "Unresolved" } &&
            FieldType("blank", "displayVersion") is { Value: "", ValueStatus: "Present" } &&
            FieldType("text", "publisher") is { Value: "Example", ValueStatus: "Present" },
            "Wrong-type display fields are unresolved and never exposed as raw data or empty strings");
        check(fieldTypes.Observations.Single(item => item.Field == "namedRegistrationsWithVersion").Value is 1 &&
            fieldTypes.Observations.Single(item => item.Field == "namedRegistrationsWithPublisher").Value is 1,
            "Only usable nonblank text contributes to version and publisher coverage");

        int keyCalls = 0;
        var nativeCap = WindowsSoftwareCollector.ReadRegistryKeySample(index =>
        {
            keyCalls++;
            return (FormattableString.Invariant($"key-{index:D4}"), WindowsSoftwareCollector.KeyEnumerationFailure.None);
        }, default);
        check(keyCalls == WindowsSoftwareCollector.MaximumEntriesPerSource + 1 &&
            nativeCap.HasMore && nativeCap.Keys.Count == WindowsSoftwareCollector.MaximumEntriesPerSource &&
            !nativeCap.Keys.Contains("key-1024"), "One lookahead detects a truncated key sample without giving the extra key to the registration reader");
        var nativeComplete = WindowsSoftwareCollector.ReadRegistryKeySample(index =>
            (index == 0 ? "z" : index == 1 ? "A" : null, WindowsSoftwareCollector.KeyEnumerationFailure.None), default);
        check(!nativeComplete.HasMore && nativeComplete.Keys.SequenceEqual(["A", "z"]),
            "Completed key samples retain deterministic ordering without reading every name in an oversized view");
        var nativeDuplicate = WindowsSoftwareCollector.ReadRegistryKeySample(index =>
            (index == 0 ? "Fixture" : "fixture", WindowsSoftwareCollector.KeyEnumerationFailure.None), default);
        check(nativeDuplicate.Failure == WindowsSoftwareCollector.KeyEnumerationFailure.ReadError &&
            nativeDuplicate.Keys.SequenceEqual(["Fixture"]), "Duplicate key evidence cannot inflate a changing registry sample");
        var nativeDenied = WindowsSoftwareCollector.ReadRegistryKeySample(index =>
            index == 0 ? ("Fixture", WindowsSoftwareCollector.KeyEnumerationFailure.None)
            : (null, WindowsSoftwareCollector.KeyEnumerationFailure.AccessDenied), default);
        check(nativeDenied.Failure == WindowsSoftwareCollector.KeyEnumerationFailure.AccessDenied &&
            nativeDenied.Keys.SequenceEqual(["Fixture"]), "Interrupted key samples preserve earlier evidence and the actual failure class");

        var many = new WindowsSoftwareCollector(() => true, () =>
        [
            new RegistrySource("fixture", _ => Enumerable.Range(0, WindowsSoftwareCollector.MaximumEntriesPerSource + 1)
                .Select(index => new Registration(index.ToString(), "Product", null, null)))
        ]);
        var capped = await many.CollectAsync(default);
        check(capped.Observations.Single(item => item.Field == "entryLimitReached").Value is true &&
            capped.Observations.Count(item => item.Field == "displayName") == WindowsSoftwareCollector.MaximumEntriesPerSource,
            "Software enumeration reports when its entry budget truncates results");
        check(capped.Observations.Single(item => item.Field == "registrationSampleCoverage").Value is "Truncated" &&
            capped.Observations.Single(item => item.Field == "sampledRegistrations").Value is int samples &&
            samples == WindowsSoftwareCollector.MaximumEntriesPerSource,
            "The counts describe the bounded sample, not the extra candidate used to detect truncation");

        var metadata = await new WindowsSoftwareCollector(() => true, () =>
        [
            new RegistrySource("machine", _ =>
            [
                new Registration("reported", "Product", "2.0", "Vendor"),
                new Registration("blank", "Product", "   ", "Vendor"),
                new Registration("oversized", "Product", "1.0", new string('x', 4097)),
                new Registration("unnamed", null, "2.0", "Vendor"),
                new Registration("denied", null, null, null, "NotAccessible")
            ]),
            new RegistrySource("empty", _ => []),
            new RegistrySource("inaccessible", _ => throw new UnauthorizedAccessException())
        ]).CollectAsync(default);
        Observation Summary(string scope, string field) =>
            metadata.Observations.Single(item => item.Entity == scope && item.Field == field);
        check(Summary("machine", "namedRegistrationsWithVersion") is { Value: 2, Unit: "count", EvidenceType: "Inferred" } &&
            Summary("machine", "namedRegistrationsWithoutUsableVersion").Value is 1 &&
            Summary("machine", "namedRegistrationsWithPublisher").Value is 2 &&
            Summary("machine", "namedRegistrationsWithoutUsablePublisher").Value is 1 &&
            Summary("machine", "registrationSampleCoverage").Value is "Partial",
            "Metadata counts use only readable named registrations and classify blank or oversized values as unusable");
        check(Summary("empty", "namedRegistrationsWithVersion") is { Value: 0, ValueStatus: "Present" } &&
            Summary("inaccessible", "namedRegistrationsWithVersion") is { Value: null, ValueStatus: "NotAccessible" } &&
            Summary("inaccessible", "namedRegistrationsWithoutUsablePublisher").Value is null,
            "An inaccessible view never substitutes observed zero metadata");

        var dates = await new WindowsSoftwareCollector(() => true, () =>
        [
            new RegistrySource("dates", _ =>
            [
                new Registration("valid", "Product", null, null, DeclaredDate: WindowsSoftwareCollector.NormalizeRegistrationDate("20260228")),
                new Registration("blank", "Product", null, null, DeclaredDate: WindowsSoftwareCollector.NormalizeRegistrationDate("  ")),
                new Registration("empty-date", "Product", null, null, DeclaredDate: WindowsSoftwareCollector.NormalizeRegistrationDate("")),
                new Registration("missing", "Product", null, null),
                new Registration("malformed", "Product", null, null, DeclaredDate: WindowsSoftwareCollector.NormalizeRegistrationDate("20260230")),
                new Registration("denied", "Product", null, null, DeclaredDate: new(null, "NotAccessible"))
            ]),
            new RegistrySource("no-scope", _ => throw new UnauthorizedAccessException())
        ]).CollectAsync(default);
        Observation DateCount(string scope, string field) =>
            dates.Observations.Single(item => item.Entity == scope && item.Field == field);
        check(DateCount("dates", "validDeclaredInstallDateCount").Value is 1 &&
            DateCount("dates", "blankDeclaredInstallDateCount").Value is 2 &&
            DateCount("dates", "unavailableDeclaredInstallDateCount").Value is 3 &&
            DateCount("no-scope", "blankDeclaredInstallDateCount") is { Value: null, ValueStatus: "NotAccessible" } &&
            dates.Observations.Count(item => item.Field == "registeredInstallDate" && item.Value is string) == 1,
            "The bounded scope separates explicit blank declarations from unavailable dates without echoing invalid data");

        var candidateEvidence = await new WindowsSoftwareCollector(() => true, () =>
        [
            new RegistrySource("machine-view", _ =>
            [
                new Registration("m-1", " Shared Label ", "1.0", "A"),
                new Registration("m-2", "Only Here", null, null),
                new Registration("m-3", "Only Here", null, null)
            ]),
            new RegistrySource("user-view", _ => [new Registration("u-1", "shared label", "2.0", "B")]),
            new RegistrySource("denied-view", _ => throw new UnauthorizedAccessException())
        ]).CollectAsync(default);
        check(candidateEvidence.Observations.Single(item => item.Field == "sameDisplayLabelCrossViewCandidateGroups") is
                { Value: 1, ValueStatus: "Partial" } &&
            candidateEvidence.Observations.Single(item => item.Field == "sameDisplayLabelCrossViewCandidateRows") is
                { Value: 2, Unit: "count", EvidenceType: "Inferred" } &&
            candidateEvidence.Observations.Count(item => item.Field == "displayName") == 4 &&
            candidateEvidence.Observations.Count(item => item.Field == "registeredInstallDate" &&
                item.ValueStatus == "Missing") == 4,
            "Same-label values form unresolved cross-view candidates without merging entries or inventing dates");
        check(capped.Observations.Single(item => item.Field == "sameDisplayLabelCrossViewCandidateGroups") is
            { Value: null, ValueStatus: "Unresolved" }, "One bounded view cannot establish cross-view coverage");

        var unsupported = new WindowsSoftwareCollector(() => false, () => throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "08") is WindowsSoftwareCollector,
            "Software module uses the independent platform-guarded collector");
    }

    private static void CheckSuppliedArchitecture(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), snapshot = Guid.NewGuid(), package = Guid.NewGuid(), other = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 9, 20, 0, 0, TimeSpan.FromHours(3.5));
        const SuppliedSoftwareEvidenceSource manifest = SuppliedSoftwareEvidenceSource.PackageManifest;
        const SuppliedSoftwareEvidenceSource registry = SuppliedSoftwareEvidenceSource.UninstallRegistration;
        const SuppliedSoftwareEvidenceSource runtime = SuppliedSoftwareEvidenceSource.NonRegistryRuntimeLayout;
        var app = new SuppliedSoftwareEvidence(scope, snapshot, package, manifest, now,
            SuppliedSoftwareCoverage.Complete, SuppliedSoftwareArchitecture.X86, SuppliedPackageIdentityKind.MsixPackageFamily);
        var registration = app with { Source = registry, Architecture = null, IdentityKind = null };
        var layout = registration with { Source = runtime, Architecture = SuppliedSoftwareArchitecture.Arm64 };
        Collection Project(params SuppliedSoftwareEvidence[] source) =>
            ApprovedSoftwareArchitectureReport.Project(scope, snapshot, now, [package], source);
        Observation Get(Collection report, SuppliedSoftwareEvidenceSource source, string field) =>
            report.Observations.Single(row => row.Entity.EndsWith("." + source, StringComparison.Ordinal) && row.Field == field);

        var valid = Project(app, app, registration, layout, layout with { Snapshot = other },
            app with { Scope = other }, registration with { PackageReference = other });
        check(valid.Status == RunStatus.Success &&
            Get(valid, manifest, "applicationArchitecture").Value is "X86" &&
            Get(valid, manifest, "packageIdentityKind").Value is "MsixPackageFamily" &&
            Get(valid, runtime, "runtimeArchitecture").Value is "Arm64" &&
            Get(valid, registry, "registrationEvidence").Value is "SuppliedDeclaration" &&
            valid.Observations.All(o => o.ObservedAtUtc.Offset == TimeSpan.Zero),
            "Approved software sources preserve package kind and independent application/runtime architectures.");

        var gaps = Project(app with { Coverage = SuppliedSoftwareCoverage.Partial, Architecture = null },
            registration, layout with { Coverage = SuppliedSoftwareCoverage.AccessDenied, Architecture = null });
        check(gaps.Status == RunStatus.Partial &&
            Get(gaps, manifest, "applicationArchitecture").ValueStatus == "NotCollected" &&
            Get(gaps, registry, "sourceCoverage").Value is "Complete" &&
            Get(gaps, runtime, "sourceCoverage").Value is "AccessDenied" &&
            !gaps.Observations.Any(o => o.Field == "runtimeArchitecture"),
            "Registration cannot fill unreadable runtime layout or unknown manifest architecture.");

        var malformed = Project(app, app with { Architecture = SuppliedSoftwareArchitecture.X64 },
            registration with { Architecture = SuppliedSoftwareArchitecture.X64 },
            layout with { Architecture = SuppliedSoftwareArchitecture.Neutral });
        check(malformed.Status == RunStatus.Partial &&
            Get(malformed, manifest, "sourceCoverage").Value is "Ambiguous" &&
            Get(malformed, registry, "sourceCoverage").Value is "InvalidEvidence" &&
            Get(malformed, runtime, "sourceCoverage").Value is "InvalidEvidence" &&
            Get(Project(registration), runtime, "sourceCoverage").Value is "NotCollected",
            "Conflicting declarations, guessed registry architecture and invalid runtime architecture are rejected.");
        check(ApprovedSoftwareArchitectureReport.Project(scope, snapshot, now, [package, package], []).Observations.Count == 0,
            "Duplicate approvals fail closed before projecting package evidence.");

        var directory = Directory.CreateTempSubdirectory("emi-approved-software-architecture-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, valid.Status,
                [new(Guid.NewGuid(), new("08", "Installed software"), now, now, 0, valid)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("applicationArchitecture", StringComparison.Ordinal) &&
                html.Contains("runtimeArchitecture", StringComparison.Ordinal) &&
                new[] {scope, snapshot, package, other}.All(identifier =>
                    !html.Contains(identifier.ToString("D"), StringComparison.OrdinalIgnoreCase) &&
                    !json.Contains(identifier.ToString("D"), StringComparison.OrdinalIgnoreCase)),
                "Standard software reports distinguish architecture sources without exposing input reference tokens.");
        }
        finally { directory.Delete(recursive: true); }
    }
}
