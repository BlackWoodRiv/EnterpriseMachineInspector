using EMI.Application;
using EMI.Reporting;
using System.Text.Json;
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
        await CheckApprovedServicingAsync(check);
        await CheckApprovedIdentityIntegrationAsync(check);
        await CheckApprovedPostureIntegrationAsync(check);
        CheckScopedSupplementalInventory(check);
        CheckApprovedRecoveryEvidence(check);
        await CheckScopedOsCollectorAsync(check);
        await CheckSuppliedDeviceJoinAsync(check);
        await CheckScopedServicingAsync(check);
        await CheckScopedUpdateEvidenceAsync(check);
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
    private static async Task CheckScopedOsCollectorAsync(Action<bool, string> check)
    {
        var scope = Guid.NewGuid();
        var snapshot = Guid.NewGuid();
        var foreign = Guid.NewGuid();
        var at = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.Zero);
        var clock = new OsFixtureClock(at);
        var selection = new[] { SupplementalOsSource.OptionalFeature };
        var approval = new ApprovedSuppliedOsScope(scope, snapshot, at.AddMinutes(-1), at.AddMinutes(1),
            selection, IncludeRecovery: true);
        var configured = new SuppliedRecoveryObservation<bool>(scope, snapshot, at, RecoverySourceCoverage.Observed, true);
        var available = new SuppliedRecoveryObservation<RecoveryAvailability>(scope, snapshot, at,
            RecoverySourceCoverage.Observed, RecoveryAvailability.Available);
        var supplemental = new SuppliedOsSupplementalSnapshot(snapshot, [
            new(scope, SupplementalOsSource.OptionalFeature, at, SupplementalOsCoverage.Complete,
                [new(SupplementalOsItem.WslFeature, "Disabled")]),
            new(scope, SupplementalOsSource.Sdk, at, SupplementalOsCoverage.Complete,
                [new(SupplementalOsItem.DotNetSdk, "8.0.456")])
        ]);
        int calls = 0;
        bool original = false;
        ValueTask<SuppliedOsScanInputs> Supply(ApprovedSuppliedOsScope grant, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            calls++;
            original = grant.SupplementalSources.SequenceEqual([SupplementalOsSource.OptionalFeature]);
            return ValueTask.FromResult(new SuppliedOsScanInputs(supplemental, configured, available));
        }

        var blank = new ScopedOsEvidenceCollector(approval with { Snapshot = Guid.Empty }, Supply, clock);
        var expired = new ScopedOsEvidenceCollector(approval with { ExpiresAt = at }, Supply, clock);
        check((await blank.CollectAsync(default)).Status == RunStatus.Skipped &&
              (await expired.CollectAsync(default)).Status == RunStatus.Skipped && calls == 0,
            "An absent or expired operating-system approval cannot invoke a provider.");

        var valid = new ScopedOsEvidenceCollector(approval, Supply, clock);
        selection[0] = SupplementalOsSource.Sdk;
        var scan = await new Scanner(new CollectorRegistry([valid]), clock)
            .ScanAsync("fixture-machine", "custom", [valid.Descriptor], default);
        var rows = scan.Runs.Single().Result.Observations;
        check(scan.Status == RunStatus.Partial && original && calls == 1 &&
            rows.Any(row => row is { Entity: "os.supplemental.OptionalFeature.WslFeature", Field: "observedValue", Value: "Disabled" }) &&
            rows.Any(row => row is { Field: "comparison", Value: "EnabledAndObservedAvailable" }) &&
            rows.Any(row => row is { Field: "rejectedSupplementalSampleCount", Value: 1 }) &&
            rows.All(row => row.Value is not "8.0.456"),
            "A standard scan preserves the approved selection and never admits an unapproved source.");

        var folder = Directory.CreateTempSubdirectory("emi-approved-scoped-os-");
        try
        {
            ReportWriter.Write(scan, folder);
            var report = ReportValidator.LoadSnapshot(folder);
            string html = File.ReadAllText(Path.Combine(folder.FullName, "index.html"));
            string json = File.ReadAllText(Path.Combine(folder.FullName, "summary.json"));
            check(report is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("EnabledAndObservedAvailable", StringComparison.Ordinal) &&
                html.Contains("WslFeature", StringComparison.Ordinal) &&
                new[] {scope.ToString(), snapshot.ToString(), "8.0.456"}.All(token =>
                    !html.Contains(token, StringComparison.OrdinalIgnoreCase) && !json.Contains(token, StringComparison.OrdinalIgnoreCase)),
                "Validated HTML/JSON show separate authorized sources, not scope IDs or unapproved additions.");
        }
        finally { folder.Delete(recursive: true); }

        var independent = new ScopedOsEvidenceCollector(approval with
            { SupplementalSources = [SupplementalOsSource.OptionalFeature] }, (_, _) => ValueTask.FromResult(
                new SuppliedOsScanInputs(supplemental with { Snapshot = foreign }, configured, available)), clock);
        var reportWithMissingSource = await independent.CollectAsync(default);
        check(reportWithMissingSource.Observations.Any(row => row is
                { Entity: "os.approvedCoverage", Field: "supplemental", Value: "Partial" }) &&
            reportWithMissingSource.Observations.Any(row => row is
                { Entity: "os.approvedCoverage", Field: "supplementalReason", Value: "OsSupplementalSnapshotMismatch" }) &&
            reportWithMissingSource.Observations.Any(row => row is
                { Field: "comparison", Value: "EnabledAndObservedAvailable" }),
            "An unmatched supplemental snapshot does not discard independent valid recovery evidence.");

        var late = new ScopedOsEvidenceCollector(approval, (_, _) =>
        {
            clock.Now = approval.ExpiresAt;
            return ValueTask.FromResult(new SuppliedOsScanInputs(supplemental, configured, available));
        }, clock);
        check((await late.CollectAsync(default)) is { ErrorCode: "OsEvidenceWindowClosed", Observations.Count: 0 },
            "Expiration during collection rejects the supplied evidence before export.");
    }

    private static async Task CheckSuppliedDeviceJoinAsync(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.Zero);
        var scope = Guid.NewGuid();
        var snapshot = Guid.NewGuid();
        var from = now.AddHours(-1);
        var signal = new SuppliedDeviceJoinFlag(scope, snapshot, now, DeviceJoinCoverage.Observed, true);
        Collection Project(SuppliedDeviceJoinFlag? domain, SuppliedDeviceJoinFlag? cloud) =>
            ApprovedDeviceJoinReport.Project(scope, snapshot, from, now, domain, cloud);
        static Observation Read(Collection result, string field) => result.Observations.Single(row => row.Field == field);

        foreach (var (domain, cloud, expected) in new (bool, bool, string)[]
        {
            (true, true, "DomainAndCloudDeviceJoined"), (true, false, "DomainJoinedOnly"),
            (false, true, "CloudDeviceJoinedOnly"), (false, false, "NeitherReportedJoin")
        })
        {
            var result = Project(signal with { Joined = domain }, signal with { Joined = cloud });
            check(result.Status == RunStatus.Success && Read(result, "joinClassification").Value is string kind &&
                kind == expected, "Two comparable supplied observations preserve all four join states.");
        }

        foreach (var (cloud, coverage) in new (SuppliedDeviceJoinFlag?, string)[]
        {
            (null, "NotCollected"),
            (signal with { Joined = null, Coverage = DeviceJoinCoverage.AccessDenied }, "NotAccessible"),
            (signal with { Joined = null, Coverage = DeviceJoinCoverage.Unsupported }, "NotSupported"),
            (signal with { Coverage = DeviceJoinCoverage.AccessDenied }, "Unresolved"),
            (signal with { Snapshot = Guid.NewGuid() }, "ScopeMismatch"),
            (signal with { CapturedAt = now.AddSeconds(1) }, "OutsideCaptureWindow")
        })
        {
            var result = Project(signal, cloud);
            check(result.Status == RunStatus.Partial && Read(result, "domainJoined").Value is true &&
                Read(result, "cloudDeviceJoined").Value is null && Read(result, "cloudDeviceJoined").ValueStatus == coverage &&
                Read(result, "joinClassification").Value is null, "Unavailable join evidence does not erase the other flag or imply a negative.");
        }
        check(Read(Project(signal, signal with { CapturedAt = now.AddMinutes(-11) }), "comparisonCoverage")
            .Value is "OutsideComparisonWindow", "Observations past the skew budget are retained but not combined.");

        var approval = new ApprovedSuppliedOsScope(scope, snapshot, from, now.AddMinutes(1), [], false, true);
        var clock = new OsFixtureClock(now);
        int invoked = 0;
        ValueTask<SuppliedOsScanInputs> Supply(ApprovedSuppliedOsScope _, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            invoked++;
            return ValueTask.FromResult(new SuppliedOsScanInputs(DomainJoin: signal, CloudDeviceJoin: signal));
        }
        var excluded = new ScopedOsEvidenceCollector(approval with { IncludeDeviceJoin = false }, Supply, clock);
        check((await excluded.CollectAsync(default)).Status == RunStatus.Skipped && invoked == 0,
            "No device-join provider is called without explicit approval.");
        var recoveryOnly = new ScopedOsEvidenceCollector(approval with { IncludeDeviceJoin = false, IncludeRecovery = true }, Supply, clock);
        check((await recoveryOnly.CollectAsync(default)).Observations.All(row => row.Entity != "os.approvedDeviceJoin"),
            "Approval for recovery does not include supplied join values.");
        var collector = new ScopedOsEvidenceCollector(approval, Supply, clock);
        var scan = await new Scanner(new CollectorRegistry([collector]), clock)
            .ScanAsync("fixture-machine", "custom", [collector.Descriptor], default);
        var folder = Directory.CreateTempSubdirectory("emi-approved-join-");
        try
        {
            ReportWriter.Write(scan, folder);
            var report = ReportValidator.LoadSnapshot(folder);
            string html = File.ReadAllText(Path.Combine(folder.FullName, "index.html"));
            string json = File.ReadAllText(Path.Combine(folder.FullName, "summary.json"));
            check(report is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("DomainAndCloudDeviceJoined", StringComparison.Ordinal) &&
                json.Contains("DomainAndCloudDeviceJoined", StringComparison.Ordinal) &&
                new[] {scope.ToString(), snapshot.ToString()}.All(token =>
                    !html.Contains(token, StringComparison.OrdinalIgnoreCase) && !json.Contains(token, StringComparison.OrdinalIgnoreCase)),
                "Standard validated restricted HTML/JSON hold the classification, not the scope or snapshot identifier.");
        }
        finally { folder.Delete(recursive: true); }
    }

    private static async Task CheckScopedServicingAsync(Action<bool, string> check)
    {
        var offsetTime = new DateTimeOffset(2026, 10, 14, 1, 0, 0, TimeSpan.FromHours(3));
        var now = offsetTime.ToUniversalTime();
        var clock = new OsFixtureClock(now);
        var scope = Guid.NewGuid();
        var snapshot = Guid.NewGuid();
        var approval = new ApprovedSuppliedOsScope(scope, snapshot, now.AddMinutes(-1), now.AddMinutes(1),
            [], false, IncludeServicing: true);
        var os = await new WindowsOsCollector(() => new(new Version(10, 0, 26100), Architecture.X64, 99, now, 2),
            key => key switch
            {
                "DisplayVersion" => "24H2", "EditionID" => "Professional", "CurrentBuild" => "26100",
                "InstallationType" => "Client", "ProductName" => "EMI_PRIVATE_SERVICING_NAME", _ => null
            }).CollectAsync(default);
        // Bind injected registry observations to the fixture clock rather than the test runner's clock.
        os = os with { Observations = os.Observations.Select(row => row with { ObservedAtUtc = now }).ToArray() };
        var evidence = new SuppliedWindowsServicingEvidence(scope, os, WindowsClientChannel.GeneralAvailability, offsetTime);
        var servicing = new SuppliedOsServicingSnapshot(snapshot, evidence);
        var join = new SuppliedDeviceJoinFlag(scope, snapshot, now, DeviceJoinCoverage.Observed, true);
        var state = new Observation("windowsLicense.activation", "activationState", "Activated",
            "Supplied normalized activation evidence", now, Classification: DataClassification.Restricted);
        var channel = new Observation("windowsLicense.licensing", "licenseChannel", "Volume",
            "Supplied normalized licensing metadata", now, Classification: DataClassification.Restricted);
        var licensing = new Collection(RunStatus.Partial, "Synthetic normalized licensing evidence", [
            state, channel, new("windowsLicense", "privateFixture", "EMI_PRIVATE_LICENSING", "Fixture", now)
        ]);
        var activation = new SuppliedOsActivationSnapshot(scope, snapshot, now, licensing);
        var supplied = new SuppliedOsScanInputs(DomainJoin: join, CloudDeviceJoin: join, Servicing: servicing,
            Activation: activation);
        int reads = 0;
        ValueTask<SuppliedOsScanInputs> Supply(ApprovedSuppliedOsScope _, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            reads++;
            return ValueTask.FromResult(supplied);
        }
        check((await new ScopedOsEvidenceCollector(approval with { IncludeServicing = false }, Supply, clock)
            .CollectAsync(default)).Status == RunStatus.Skipped && reads == 0,
            "Supplying lifecycle evidence cannot opt the scanner into that source.");
        var collector = new ScopedOsEvidenceCollector(approval with { IncludeDeviceJoin = true, IncludeActivation = true }, Supply, clock);
        var scan = await new Scanner(new CollectorRegistry([collector]), clock)
            .ScanAsync("fixture-machine", "custom", [collector.Descriptor], default);
        var rows = scan.Runs.Single().Result.Observations;
        check(rows.Any(row => row is { Field: "publishedServicingState", Value: "WithinPublishedWindow" }) &&
              rows.Any(row => row is { Field: "assessmentDateUtc", Value: "2026-10-13" }) &&
              rows.Any(row => row is { Field: "joinClassification", Value: "DomainAndCloudDeviceJoined" }) &&
              rows.Any(row => row is { Field: "reportedActivationState", Value: "Activated" }) &&
              rows.Any(row => row is { Field: "reportedLicenseChannel", Value: "Volume" }),
            "The normalized OS report combines independent sources, with the servicing date derived from UTC.");

        var folder = Directory.CreateTempSubdirectory("emi-approved-scoped-servicing-");
        try
        {
            ReportWriter.Write(scan, folder);
            var report = ReportValidator.LoadSnapshot(folder);
            string html = File.ReadAllText(Path.Combine(folder.FullName, "index.html"));
            string json = File.ReadAllText(Path.Combine(folder.FullName, "summary.json"));
            check(report is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("WithinPublishedWindow", StringComparison.Ordinal) && json.Contains("WithinPublishedWindow", StringComparison.Ordinal) &&
                html.Contains("reportedActivationState", StringComparison.Ordinal) &&
                json.Contains("reportedActivationState", StringComparison.Ordinal) &&
                new[] {scope.ToString(), snapshot.ToString(), "EMI_PRIVATE_SERVICING_NAME", "EMI_PRIVATE_LICENSING"}.All(token =>
                    !html.Contains(token, StringComparison.OrdinalIgnoreCase) && !json.Contains(token, StringComparison.OrdinalIgnoreCase)),
                "Restricted HTML/JSON show the published state but omit IDs and unprojected registry values.");
        }
        finally { folder.Delete(recursive: true); }

        var unapproved = await new ScopedOsEvidenceCollector(approval, Supply, clock).CollectAsync(default);
        check(unapproved.Observations.All(row => row.Entity != "os.approvedActivation"),
            "Supplying an activation result cannot opt the scanner into licensing evidence.");
        foreach (var (bad, expectedStatus) in new (SuppliedOsActivationSnapshot, string)[]
        {
            (activation with { Snapshot = Guid.NewGuid() }, "ScopeMismatch"),
            (activation with { CapturedAt = now.AddTicks(-1) }, "OutsideCaptureWindow"),
            (activation with { Licensing = licensing with { Observations = [state, state] } }, "Ambiguous"),
            (activation with { Licensing = licensing with { Status = RunStatus.NotSupported, Observations = [] } }, "Unsupported"),
            (activation with { Licensing = licensing with { Status = RunStatus.NotSupported, Observations = [state] } }, "InvalidEvidence"),
            (activation with { Licensing = licensing with { Observations = [state with
                { Value = null, ValueStatus = "NotSupported" }] } }, "Unsupported"),
            (activation with { Licensing = licensing with { Observations = [state with
                { Value = null, ValueStatus = "NotAccessible" }] } }, "AccessDenied"),
            (activation with { Licensing = licensing with { Observations = [state with
                { Value = "EMI_PRIVATE_LICENSING" }] } }, "InvalidEvidence")
        })
        {
            supplied = supplied with { Activation = bad };
            var rejected = await collector.CollectAsync(default);
            check(rejected.Observations.Any(row => row.Field == "activationCoverage" && Equals(row.Value, expectedStatus)) &&
                  rejected.Observations.Any(row => row is { Field: "reportedActivationState", Value: null }) &&
                  rejected.Observations.Any(row => row is { Field: "joinClassification", Value: "DomainAndCloudDeviceJoined" }) &&
                  rejected.Observations.Any(row => row is { Field: "publishedServicingState", Value: "WithinPublishedWindow" }),
                "Rejected or unavailable activation evidence cannot erase servicing and device-join evidence.");
        }
        foreach (string observedState in new[] { "Activated", "NotActivated", "GracePeriod", "Notification",
            "InitialGracePeriod", "OutOfToleranceGrace", "NonGenuineGrace", "ExtendedGrace" })
        {
            supplied = supplied with { Activation = activation with { Licensing = licensing with
                { Observations = [state with { Value = observedState }, channel] } } };
            var accepted = await collector.CollectAsync(default);
            check(accepted.Observations.Any(row => row.Field == "reportedActivationState" && Equals(row.Value, observedState)) &&
                accepted.Observations.Any(row => row is { Field: "reportedLicenseChannel", Value: "Volume" }),
                "All normalized producer activation states survive the OS projection.");
        }

        foreach (string observedChannel in new[] { "Retail", "Oem", "Volume" })
        {
            supplied = supplied with { Activation = activation with { Licensing = licensing with
                { Observations = [state, channel with { Value = observedChannel }] } } };
            var accepted = await collector.CollectAsync(default);
            check(accepted.Observations.Any(row => row.Field == "reportedLicenseChannel" && Equals(row.Value, observedChannel)),
                "Only normalized licensing channels are projected.");
        }

        supplied = supplied with { Activation = activation with { Licensing = licensing with
            { Observations = [state, channel, channel] } } };
        var duplicateChannel = await collector.CollectAsync(default);
        check(duplicateChannel.Observations.Any(row => row is { Field: "reportedActivationState", Value: "Activated" }) &&
            duplicateChannel.Observations.Any(row => row is { Field: "licenseChannelCoverage", Value: "Ambiguous" }) &&
            duplicateChannel.Observations.Any(row => row is { Field: "reportedLicenseChannel", Value: null }),
            "Ambiguous channel metadata cannot erase valid activation state.");

        supplied = supplied with { Activation = activation with { Licensing = licensing with
            { Observations = [state, state, channel] } } };
        var duplicateState = await collector.CollectAsync(default);
        check(duplicateState.Observations.Any(row => row is { Field: "activationCoverage", Value: "Ambiguous" }) &&
            duplicateState.Observations.Any(row => row is { Field: "reportedLicenseChannel", Value: "Volume" }),
            "Ambiguous activation cannot erase independently valid channel metadata.");

        supplied = supplied with { Activation = activation with { Licensing = licensing with
            { Observations = [state, channel with { Value = "EMI_PRIVATE_LICENSING" }] } } };
        var unknownChannel = await collector.CollectAsync(default);
        check(unknownChannel.Observations.Any(row => row is { Field: "licenseChannelCoverage", Value: "InvalidEvidence" }) &&
            unknownChannel.Observations.All(row => row.Value is not "EMI_PRIVATE_LICENSING"),
            "Unrecognized licensing payloads are not exported.");

        supplied = supplied with { Activation = activation };
        supplied = supplied with { Servicing = servicing with { Evidence = evidence with { OperatingSystem = os with
        {
            Observations = [.. os.Observations, new("os", "unrelated", "SHOULD_NOT_APPEAR", "fixture", now.AddMinutes(-2))]
        } } } };
        var cleanServicing = await collector.CollectAsync(default);
        check(cleanServicing.Observations.Any(row => row is
                { Field: "publishedServicingState", Value: "WithinPublishedWindow" }) &&
            cleanServicing.Observations.All(row => row.Value is not "SHOULD_NOT_APPEAR"),
            "An irrelevant stale OS observation cannot erase valid allowlisted servicing identity or leak into a report.");
        supplied = supplied with { Servicing = servicing with { Evidence = evidence with { OperatingSystem = os with
        {
            Observations = Enumerable.Repeat(os.Observations[0], 129).ToArray()
        } } } };
        var overBudgetServicing = await collector.CollectAsync(default);
        check(overBudgetServicing.Observations.Any(row => row is
                { Field: "servicingReason", Value: "OsServicingEvidenceLimit" }) &&
            overBudgetServicing.Observations.Any(row => row is { Field: "reportedActivationState", Value: "Activated" }),
            "The original servicing source limit is enforced before filtering without erasing independent activation.");

        foreach (var invalid in new SuppliedOsServicingSnapshot?[]
        {
            null,
            servicing with { Snapshot = Guid.NewGuid() },
            servicing with { Evidence = evidence with { ChannelObservedAt = now.AddTicks(1) } },
            servicing with { Evidence = evidence with { OperatingSystem = os with { Observations =
                os.Observations.Select(row => row with { ObservedAtUtc = now.AddMinutes(-2) }).ToArray() } } }
        })
        {
            supplied = supplied with { Servicing = invalid };
            var result = await collector.CollectAsync(default);
            check(result.Observations.Any(row => row is { Field: "servicing", Value: "Partial" }) &&
                  result.Observations.All(row => row.Entity != "windows.servicing.publishedClient") &&
                  result.Observations.Any(row => row is { Field: "joinClassification", Value: "DomainAndCloudDeviceJoined" }),
                "Missing, foreign, future or pre-approval servicing evidence cannot erase allowed device-join results.");
        }
    }

    private static async Task CheckScopedUpdateEvidenceAsync(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), snapshot = Guid.NewGuid(), eventId = Guid.NewGuid(), foreign = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero);
        var clock = new OsFixtureClock(now);
        var start = now.AddMinutes(-5);
        var approval = new ApprovedSuppliedOsScope(scope, snapshot, start, now.AddMinutes(1), [],
            IncludeRecovery: true, IncludeUpdateEvidence: true, IncludeSecureBoot: true, IncludeHypervisor: true);
        var policy = new WindowsUpdatePolicyClaim(scope, start, UpdateEvidenceCoverage.ObservedComplete,
            WindowsUpdateSourceKind.ManagedIntranet);
        var outcome = new WindowsUpdateOutcomeClaim(eventId, start.AddDays(-1), UpdateHistoryOperation.Install,
            UpdateHistoryOutcome.Succeeded);
        var history = new WindowsUpdateOutcomeWindow(scope, now.AddDays(-2), now,
            UpdateEvidenceCoverage.ObservedComplete, [outcome]);
        var updates = new SuppliedOsUpdateSnapshot(snapshot, policy, history);
        var recovery = new SuppliedRecoveryObservation<bool>(scope, snapshot, now, RecoverySourceCoverage.Observed, true);
        var boot = new SuppliedOsPostureFlag(scope, snapshot, OsPostureSource.SecureBootRegistry, start,
            OsPostureCoverage.Observed, false);
        var hypervisor = new SuppliedOsPostureFlag(scope, snapshot, OsPostureSource.HypervisorPresentBit, now,
            OsPostureCoverage.Observed, true);
        ScopedOsEvidenceCollector Create(ApprovedSuppliedOsScope selected, SuppliedOsUpdateSnapshot? supplied,
            SuppliedOsPostureFlag? security = null, SuppliedOsPostureFlag? virtualization = null) =>
            new(selected, (_, _) => ValueTask.FromResult(new SuppliedOsScanInputs(RecoveryConfiguration: recovery,
                Updates: supplied, SecureBoot: security, Hypervisor: virtualization)), clock);
        static object? Value(Collection report, string field) => report.Observations.Single(row => row.Field == field).Value;

        var collector = Create(approval, updates, boot, hypervisor);
        var scan = await new Scanner(new CollectorRegistry([collector]), clock)
            .ScanAsync("fixture-machine", "custom", [collector.Descriptor], default);
        var result = scan.Runs.Single().Result;
        check(Value(result, "declaredUpdateSource") is "ManagedIntranet" &&
              Value(result, "observedEventCount") is 1 && Value(result, "configuredEnabled") is true,
            "The scoped OS report preserves update policy, historical events and recovery as independent evidence.");
        var noUpdateApproval = await Create(approval with { IncludeUpdateEvidence = false }, updates).CollectAsync(default);
        var foreignSnapshot = await Create(approval, updates with { Snapshot = foreign }).CollectAsync(default);
        check(new[] { noUpdateApproval, foreignSnapshot }.All(item =>
                  Value(item, "configuredEnabled") is true &&
                  item.Observations.All(row => !row.Entity.StartsWith("windowsUpdate.", StringComparison.Ordinal))),
            "An absent approval or foreign update snapshot cannot disclose update evidence or erase recovery.");
        check(foreignSnapshot.Observations.Any(row => row is { Field: "updatesReason", Value: "OsUpdateSnapshotMismatch" }) &&
            noUpdateApproval.Observations.All(row => row.Field != "updatesReason"),
            "An explicitly rejected update snapshot is distinguishable from a source that was not selected.");

        var stalePolicy = await Create(approval, updates with { Policy = policy with { ObservedAt = start.AddTicks(-1) } })
            .CollectAsync(default);
        var deniedHistory = await Create(approval, updates with { Outcomes = history with
            { Coverage = UpdateEvidenceCoverage.AccessDenied, Events = [] } }).CollectAsync(default);
        var staleHistory = await Create(approval, updates with { Outcomes = history with { To = start.AddTicks(-1) } })
            .CollectAsync(default);
        check(Value(stalePolicy, "sourcePolicyCoverage") is "OutsideCaptureWindow" &&
              Value(stalePolicy, "declaredUpdateSource") is null && Value(stalePolicy, "observedEventCount") is 1 &&
              Value(deniedHistory, "outcomeCoverage") is "AccessDenied" &&
              Value(deniedHistory, "observedEventCount") is null && Value(deniedHistory, "declaredUpdateSource") is "ManagedIntranet" &&
              Value(staleHistory, "outcomeCoverage") is "OutsideCaptureWindow" && Value(staleHistory, "observedEventCount") is null,
            "Stale and denied source observations remain distinct and cannot suppress the independently accepted source.");

        var deniedBoot = await Create(approval, updates, boot with
            { Coverage = OsPostureCoverage.AccessDenied, Reported = null }, hypervisor).CollectAsync(default);
        var foreignHypervisor = await Create(approval, updates, boot, hypervisor with { Snapshot = foreign })
            .CollectAsync(default);
        var unsupported = await Create(approval, updates, boot with
            { Coverage = OsPostureCoverage.Unsupported, Reported = null }).CollectAsync(default);
        var unapproved = await Create(approval with { IncludeSecureBoot = false, IncludeHypervisor = false },
            updates, boot, hypervisor).CollectAsync(default);
        static Observation Flag(Collection item, string field) => item.Observations.Single(row => row.Field == field);
        check(Flag(result, "registryReportedSecureBootEnabled") is { Value: false, ValueStatus: "Present" } &&
              Flag(result, "hypervisorPresentReported") is { Value: true, ValueStatus: "Present" } &&
              Flag(deniedBoot, "registryReportedSecureBootEnabled") is { Value: null, ValueStatus: "NotAccessible" } &&
              Flag(deniedBoot, "hypervisorPresentReported").Value is true &&
              deniedBoot.Observations.Any(row => row is { Entity: "os.approvedSecurity",
                  Field: "sourceCoverage", Value: "AccessDenied" } && row.ObservedAtUtc == start) &&
              Flag(deniedBoot, "configuredEnabled").ObservedAtUtc == now &&
              Flag(foreignHypervisor, "registryReportedSecureBootEnabled").Value is false &&
              Flag(foreignHypervisor, "hypervisorPresentReported") is { Value: null, ValueStatus: "Unresolved" },
            "Reported flags, denial and scope mismatch preserve each independent stream.");
        check(Flag(unsupported, "registryReportedSecureBootEnabled") is { Value: null, ValueStatus: "NotSupported" } &&
              Flag(unsupported, "hypervisorPresentReported") is { Value: null, ValueStatus: "NotCollected" } &&
              unapproved.Observations.All(row => row.Entity is not ("os.approvedSecurity" or "os.approvedVirtualization")),
            "Unsupported, missing and unapproved posture have separate report outcomes.");

        var folder = Directory.CreateTempSubdirectory("emi-approved-scoped-os-updates-");
        try
        {
            ReportWriter.Write(scan, folder);
            var bundle = ReportValidator.LoadSnapshot(folder);
            string html = File.ReadAllText(Path.Combine(folder.FullName, "index.html"));
            string json = File.ReadAllText(Path.Combine(folder.FullName, "summary.json"));
            check(bundle is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                  html.Contains("latestObservedOutcome", StringComparison.Ordinal) &&
                  json.Contains("declaredUpdateSource", StringComparison.Ordinal) &&
                  html.Contains("registryReportedSecureBootEnabled", StringComparison.Ordinal) &&
                  json.Contains("hypervisorPresentReported", StringComparison.Ordinal) &&
                  new[] {scope, snapshot, eventId}.All(id => !html.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase) &&
                      !json.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase)),
                "Standard restricted HTML/JSON retain scoped OS update observations without exporting control identifiers.");
        }
        finally { folder.Delete(recursive: true); }
    }

    private sealed class OsFixtureClock(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static void CheckApprovedRecoveryEvidence(Action<bool, string> check)
    {
        var scope = Guid.NewGuid();
        var snapshot = Guid.NewGuid();
        var other = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.Zero);
        const RecoverySourceCoverage observed = RecoverySourceCoverage.Observed;
        var configured = new SuppliedRecoveryObservation<bool>(scope, snapshot, now, observed, false);
        var available = new SuppliedRecoveryObservation<RecoveryAvailability>(scope, snapshot, now, observed,
            RecoveryAvailability.Available);
        Collection Project(SuppliedRecoveryObservation<bool>? config,
            SuppliedRecoveryObservation<RecoveryAvailability>? state) =>
            ApprovedOsRecoveryReport.Project(scope, snapshot, now.AddHours(-1), now, config, state);
        static Observation Get(Collection report, string field) => report.Observations.Single(row => row.Field == field);

        var valid = Project(configured, available);
        var unavailable = Project(configured with { Value = true }, available with { Value = RecoveryAvailability.Unavailable });
        check(valid.Status == RunStatus.Success && Get(valid, "configuredEnabled") is
            { Value: false, EvidenceType: "Configured" } &&
            Get(valid, "observedAvailability") is { Value: "Available", EvidenceType: "Observed" } &&
            Get(valid, "comparison").Value is "DisabledAndObservedAvailable" &&
            Get(unavailable, "comparison").Value is "EnabledAndObservedUnavailable",
            "Configuration is kept independent from observed availability without inferring readiness.");

        var denied = Project(null, available with { Coverage = RecoverySourceCoverage.AccessDenied, Value = null });
        var unsupported = Project(configured, available with { Coverage = RecoverySourceCoverage.Unsupported, Value = null });
        var contradictory = Project(configured, available with { Coverage = RecoverySourceCoverage.AccessDenied });
        check(denied.Status == RunStatus.Partial &&
            Get(denied, "configuredEnabled").ValueStatus == "NotCollected" &&
            Get(denied, "observedAvailability").ValueStatus == "NotAccessible" &&
            Get(unsupported, "observedAvailability").ValueStatus == "NotSupported" &&
            Get(contradictory, "observedAvailability").ValueStatus == "Unresolved" &&
            Get(denied, "comparison").Value is "NotComparable",
            "Denied, unsupported and inconsistent coverage cannot be interpreted as observed unavailability.");

        var foreign = Project(configured, available with { Snapshot = other });
        var skewed = Project(configured, available with { CapturedAt = now.AddMinutes(-11) });
        var future = Project(configured with { CapturedAt = now.AddSeconds(1) }, available);
        check(Get(foreign, "observedAvailability").ValueStatus == "ScopeMismatch" &&
            Get(future, "configuredEnabled").ValueStatus == "OutsideCaptureWindow" &&
            Get(skewed, "comparison").Value is "OutsideComparisonWindow" &&
            Get(skewed, "observedAvailability").Value is "Available",
            "Scopes and capture times gate correlation without erasing independently valid source readings.");
        var noScope = ApprovedOsRecoveryReport.Project(Guid.Empty, snapshot, now, now, configured, available);
        string json = JsonSerializer.Serialize(valid);
        check(noScope.Status == RunStatus.Skipped &&
            new[] {scope, snapshot, other}.All(id => !json.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase)),
            "No recovery evidence is exported without scope or with internal identifiers.");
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

    private static async Task CheckApprovedIdentityIntegrationAsync(Action<bool, string> check)
    {
        var now = DateTimeOffset.UtcNow;
        var clock = new OsFixtureClock(now);
        var approval = new ApprovedSuppliedOsScope(Guid.NewGuid(), Guid.NewGuid(), now.AddMinutes(-1),
            now.AddMinutes(1), [], false, IncludeDeviceJoin: true, IncludeServicing: true, IncludeActivation: true);
        var baseline = new WindowsOsCollector(() => new(new Version(10, 0, 26100), Architecture.X64, 99, now, 2),
            key => key switch
            {
                "DisplayVersion" => "24H2", "EditionID" => "Enterprise", "CurrentBuild" => "26100",
                "InstallationType" => "Client", _ => null
            });
        var baselineResult = await baseline.CollectAsync(default);
        baselineResult = baselineResult with
        { Observations = baselineResult.Observations.Select(row => row with { ObservedAtUtc = now }).ToArray() };
        var baselineFixture = new IdentityFixtureCollector("02", baselineResult);
        var licensing = new IdentityFixtureCollector("37", new(RunStatus.Partial, "Fixture", [
            new("windowsLicense.activation", "activationState", "Activated", "Fixture", now),
            new("windowsLicense.licensing", "licenseChannel", "Retail", "Fixture", now),
            new("windowsLicense", "unprojected", "EMI_PRIVATE_LICENSING", "Fixture", now)
        ]));
        int domainReads = 0;
        (bool?, string) Domain(CancellationToken token) { token.ThrowIfCancellationRequested(); domainReads++; return (true, "Present"); }
        var approved = new ApprovedOsIdentityCollector(baselineFixture, licensing, Domain, approval,
            WindowsClientChannel.GeneralAvailability, clock);
        var result = await new Scanner(new CollectorRegistry([approved]), clock)
            .ScanAsync("fixture", "custom", [approved.Descriptor], default);
        var rows = result.Runs.Single().Result.Observations;
        check(rows.Any(row => row is { Field: "publishedEndOfUpdates", Value: "2027-10-12" }) &&
            rows.Any(row => row is { Field: "domainJoined", Value: true }) &&
            rows.Any(row => row is { Field: "cloudDeviceJoined", Value: null }) &&
            rows.Any(row => row is { Field: "reportedActivationState", Value: "Activated" }) &&
            rows.Any(row => row is { Field: "reportedLicenseChannel", Value: "Retail" }) &&
            rows.All(row => row.Value is not "EMI_PRIVATE_LICENSING") && domainReads == 1 && licensing.Reads == 1,
            "The selected OS scan composes baseline, published lifecycle, domain flag and safe activation data");
        var expired = new ApprovedOsIdentityCollector(baselineFixture, licensing, Domain,
            approval with { ExpiresAt = now }, WindowsClientChannel.GeneralAvailability, clock);
        var refused = await expired.CollectAsync(default);
        check(refused.Observations.Any(row => row.Field == "version") &&
            refused.Observations.All(row => row.Field != "reportedActivationState") &&
            domainReads == 1 && licensing.Reads == 1, "Expired approval preserves baseline without optional reads");
        var unknown = new ApprovedOsIdentityCollector(baselineFixture, licensing,
            _ => (null, "NotAccessible"), approval, WindowsClientChannel.Unknown, clock);
        var partial = await unknown.CollectAsync(default);
        check(partial.Observations.Any(row => row is { Field: "domainJoined", Value: null, ValueStatus: "NotAccessible" }) &&
            partial.Observations.Any(row => row is { Field: "publishedServicingState", Value: "Unknown" }) &&
            partial.Observations.Any(row => row is { Field: "reportedActivationState", Value: "Activated" }),
            "Denied domain evidence and undeclared servicing channel do not erase activation");
        check(WindowsDomainJoinEvidence.Interpret(0, 3) == (true, "Present") &&
            WindowsDomainJoinEvidence.Interpret(0, 2) == (false, "Present") &&
            WindowsDomainJoinEvidence.Interpret(0, 1) == (false, "Present") &&
            WindowsDomainJoinEvidence.Interpret(0, 0) == (null, "Unresolved") &&
            WindowsDomainJoinEvidence.Interpret(5, 3) == (null, "NotAccessible"),
            "Native domain result codes do not confuse workgroup, domain, denial and unknown");
    }

    private static async Task CheckApprovedPostureIntegrationAsync(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 12, 12, 0, 0, TimeSpan.Zero);
        var clock = new OsFixtureClock(now);
        var baseline = new IdentityFixtureCollector("02", new(RunStatus.Partial, "Baseline", [
            new("os", "version", "10.0.26100", "Fixture", now)
        ]));
        var security = new IdentityFixtureCollector("22", new(RunStatus.Partial, "Security", [
            new("uac", "configuredEnableLua", true, "Fixture", now),
            new("secureBoot", "registryReportedEnabled", null, "Fixture", now, ValueStatus: "NotAccessible")
        ]));
        var updates = new IdentityFixtureCollector("23", new(RunStatus.Success, "Updates", [
            new("windowsUpdate.coverage", "historyCoverage", "CompleteSourceSample", "Fixture", now),
            new("windowsUpdate.kb:123", "observedHistoryEvents", 2, "Fixture", now)
        ]));
        var virtualization = new IdentityFixtureCollector("28", new(RunStatus.Partial, "Virtualization", [
            new("virtualization", "hypervisorPresentReported", true, "Fixture", now)
        ]));
        var approved = new ApprovedOsPostureCollector(baseline, security, updates, virtualization,
            now.AddMinutes(-1), now.AddMinutes(1), true, RecoveryAvailability.Available, clock);
        var report = await new Scanner(new CollectorRegistry([approved]), clock)
            .ScanAsync("fixture", "custom", [approved.Descriptor], default);
        var rows = report.Runs.Single().Result.Observations;
        check(rows.Any(row => row is { Entity: "os", Field: "version" }) &&
            rows.Any(row => row is { Entity: "os.uac", Field: "configuredEnableLua", Value: true }) &&
            rows.Any(row => row is { Entity: "os.secureBoot", Value: null, ValueStatus: "NotAccessible" }) &&
            rows.Any(row => row is { Entity: "os.windowsUpdate.kb:123", Field: "observedHistoryEvents", Value: 2 }) &&
            rows.Any(row => row is { Entity: "os.virtualization", Field: "hypervisorPresentReported", Value: true }) &&
            rows.Any(row => row is { Field: "declaredRecoveryConfiguration", Value: true, EvidenceType: "Configured" }) &&
            rows.Any(row => row is { Field: "declaredRecoveryAvailability", Value: "Available", EvidenceType: "Configured" }),
            "The explicit OS report composes all four posture sources and distinguishes declarations from native facts");
        var expired = await new ApprovedOsPostureCollector(baseline, security, updates, virtualization,
            now.AddMinutes(-2), now, true, RecoveryAvailability.Available, clock).CollectAsync(default);
        check(expired.ErrorCode == "OsPostureScopeNotApproved" && expired.Observations.Count == 1 &&
            security.Reads == 1 && updates.Reads == 1 && virtualization.Reads == 1,
            "Expired approval preserves ordinary inventory without optional provider reads");
        var denied = new IdentityFixtureCollector("22", new(RunStatus.AccessDenied, "Private failure", []));
        var unknown = await new ApprovedOsPostureCollector(baseline, denied, updates, virtualization,
            now.AddMinutes(-1), now.AddMinutes(1), null, null, clock).CollectAsync(default);
        check(unknown.Observations.Any(row => row is { Entity: "os.postureCoverage", Field: "security", Value: "AccessDenied" }) &&
            unknown.Observations.Any(row => row is { Field: "observedHistoryEvents", Value: 2 }) &&
            unknown.Observations.Any(row => row is { Field: "declaredRecoveryAvailability", Value: null, ValueStatus: "NotCollected" }),
            "Denied or unsupplied sources cannot erase independent update evidence or imply recovery availability");
        var foreign = new IdentityFixtureCollector("23", new(RunStatus.Partial, "Fixture", [
            new("windowsUpdate.kb:123", "rawTitle", "EMI_PRIVATE_TITLE", "Fixture", now)
        ]));
        var invalid = await new ApprovedOsPostureCollector(baseline, security, foreign, virtualization,
            now.AddMinutes(-1), now.AddMinutes(1), null, null, clock).CollectAsync(default);
        check(invalid.Observations.Any(row => row is { Entity: "os.postureCoverage", Field: "updates", Value: "InvalidEvidence" }) &&
            invalid.Observations.All(row => row.Value is not "EMI_PRIVATE_TITLE") &&
            invalid.Observations.Any(row => row is { Field: "hypervisorPresentReported", Value: true }),
            "Unexpected provider fields are rejected without losing independent virtualization");
    }

    private sealed class IdentityFixtureCollector(string id, Collection result) : EMI.Abstractions.ICollector
    {
        public CollectorDescriptor Descriptor { get; } = new(id, "Fixture");
        public int Reads { get; private set; }
        public Task<Collection> CollectAsync(CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            Reads++;
            return Task.FromResult(result);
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
        var win10End = new DateOnly(2025, 10, 14);
        check(WindowsClientLifecycle.AssessWindows10("22H2", 19045, home, ga, win10End).State ==
                PublishedServicingState.WithinPublishedWindow &&
            WindowsClientLifecycle.AssessWindows10("22H2", 19045, enterprise, ga, win10End.AddDays(1)).State ==
                PublishedServicingState.PastPublishedEnd &&
            WindowsClientLifecycle.AssessWindows10("22H2", 19045, home, ga, new(2022, 10, 17)).State ==
                PublishedServicingState.BeforeAvailability,
            "Windows 10 22H2 published dates preserve availability and end-of-regular-updates boundaries");
        check(WindowsClientLifecycle.AssessWindows10("22H2", 19044, home, ga, win10End).State ==
                PublishedServicingState.Unknown &&
            WindowsClientLifecycle.AssessWindows10("22H2", 19045, enterprise,
                WindowsClientChannel.LongTermServicing, win10End).State == PublishedServicingState.Unknown &&
            WindowsClientLifecycle.AssessWindows10("22H2", 19045, null, ga, win10End).State ==
                PublishedServicingState.Unknown &&
            WindowsClientLifecycle.AssessWindows11("22H2", 19045, home, ga, win10End).State ==
                PublishedServicingState.Unknown,
            "Unknown editions, conflicting builds and LTSC cannot inherit Windows 10 GA lifecycle dates");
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

    private static async Task CheckApprovedServicingAsync(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid();
        var now = DateTimeOffset.UtcNow;
        var asOf = new DateOnly(2026, 12, 9);
        async Task<Collection> Sample(string release, string edition, int actual, string configured, string family = "Client") =>
            await new WindowsOsCollector(() => new(new Version(10, 0, actual), Architecture.X64, 99, now, 2),
                key => key switch
                {
                    "DisplayVersion" => release, "EditionID" => edition, "CurrentBuild" => configured,
                    "InstallationType" => family, "ProductName" => "EMI_PRIVATE_PRODUCT_CANARY", _ => null
                }).CollectAsync(default);
        Collection Project(Collection evidence, WindowsClientChannel channel = WindowsClientChannel.GeneralAvailability,
            DateTimeOffset? channelAt = null) =>
            ApprovedWindowsServicingReport.Project(scope, new(scope, evidence, channel, channelAt ?? now), asOf);
        Observation Get(Collection report, string field) => report.Observations.Single(row => row.Field == field);

        var home = Project(await Sample("24H2", "Professional", 26100, "26100"));
        var enterprise = Project(await Sample("24H2", "Enterprise", 26100, "26100"));
        check(Get(home, "publishedServicingState").Value is "PastPublishedEnd" &&
            Get(enterprise, "publishedServicingState").Value is "WithinPublishedWindow" &&
            Get(enterprise, "publishedEndOfUpdates").Value is "2027-10-12" &&
            Get(enterprise, "publishedTableRevision").Value is "2026-09-29",
            "Actual normalized portable OS producer output projects edition-specific published dates and a table revision.");
        var h1 = Project(await Sample("26H1", "Core", 28000, "28000"));
        var h2 = Project(await Sample("26H2", "Education", 26300, "26300"));
        check(Get(h1, "publishedEndOfUpdates").Value is "2028-03-14" &&
            Get(h2, "publishedEndOfUpdates").Value is "2029-10-09" &&
            Get(h1, "publishedAvailableFrom").Value is "2026-02-10" &&
            Get(h2, "publishedAvailableFrom").Value is "2026-09-29",
            "Supported 26H1 and 26H2 identities are matched by exact release/build and edition, never build ordering.");
        var win10 = Project(await Sample("22H2", "Professional", 19045, "19045"));
        var win10Enterprise = Project(await Sample("22H2", "Enterprise", 19045, "19045"));
        check(new[] { win10, win10Enterprise }.All(report =>
            report.Status == RunStatus.Success &&
            Get(report, "publishedServicingState").Value is "PastPublishedEnd" &&
            Get(report, "publishedEndOfUpdates").Value is "2025-10-14" &&
            Get(report, "publishedAvailableFrom").Value is "2022-10-18" &&
            Get(report, "publishedTableRevision").Value is "2023-04-27"),
            "The normalized OS report exposes Windows 10 lifecycle dates and the announcement revision without claiming ESU eligibility");
        var win10Wrong = Project(await Sample("22H2", "Professional", 19044, "19044"));
        var win10Ltsc = Project(await Sample("22H2", "EnterpriseS", 19045, "19045"), WindowsClientChannel.LongTermServicing);
        check(new[] { win10Wrong, win10Ltsc }.All(report => report.Status == RunStatus.Partial &&
            Get(report, "publishedEndOfUpdates").Value is null),
            "Wrong builds and LTSC evidence cannot be assigned GA servicing dates");
        var conflicting = Project(await Sample("26H2", "Core", 26300, "28000"));
        var nonClient = Project(await Sample("26H2", "Core", 26300, "26300", "Server"));
        var changedChannel = Project(await Sample("24H2", "EnterpriseS", 26100, "26100"), WindowsClientChannel.LongTermServicing);
        var unknownEdition = Project(await Sample("24H2", "EnterpriseS", 26100, "26100"));
        var expired = Project(await Sample("24H2", "Professional", 26100, "26100"), channelAt: now.AddHours(1));
        check(Get(conflicting, "identityCoverage").Value is "RuntimeRegistryBuildConflict" &&
            Get(nonClient, "identityCoverage").Value is "ClientIdentityUnavailable" &&
            Get(expired, "identityCoverage").Value is "ClientIdentityUnavailable" &&
            Get(changedChannel, "identityCoverage").Value is "ChannelNotSupportedOrUnknown" &&
            Get(unknownEdition, "identityCoverage").Value is "ReleaseOrEditionNotInTable" &&
            new[] { conflicting, nonClient, expired, changedChannel, unknownEdition }.All(report =>
                report.Status == RunStatus.Partial && Get(report, "publishedEndOfUpdates").Value is null),
            "Wrong builds, stale or non-client identity, unsupported channels and unknown editions cannot inherit published dates.");
        var directory = Directory.CreateTempSubdirectory("emi-approved-servicing-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, h2.Status,
                [new(Guid.NewGuid(), new("23", "Windows Update"), now, now, 0, h2)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("publishedTableRevision", StringComparison.Ordinal) &&
                html.Contains("No latest installed patch", StringComparison.Ordinal) &&
                new[] { "EMI_PRIVATE_PRODUCT_CANARY", scope.ToString("N") }.All(marker =>
                    !html.Contains(marker, StringComparison.Ordinal) && !json.Contains(marker, StringComparison.Ordinal)),
                "Validated reports show dated source and limitations without copying OS identity payloads.");
        }
        finally { directory.Delete(recursive: true); }
    }
    private static void CheckScopedSupplementalInventory(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), foreign = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 9, 20, 0, 0, TimeSpan.FromHours(3.5));
        var all = Enum.GetValues<SupplementalOsSource>();
        SuppliedSupplementalOsInventory Snapshot(SupplementalOsSource source, params SupplementalOsFact[] facts) =>
            new(scope, source, now.AddMinutes(-2), SupplementalOsCoverage.Complete, facts);
        var rt = Snapshot(SupplementalOsSource.Runtime, new(SupplementalOsItem.DotNet, "10.0.1"),
            new(SupplementalOsItem.DotNet, "10.0.2"));
        var sdk = Snapshot(SupplementalOsSource.Sdk, new SupplementalOsFact(SupplementalOsItem.DotNetSdk, "10.0.100"));
        var features = Snapshot(SupplementalOsSource.OptionalFeature,
            new SupplementalOsFact(SupplementalOsItem.NetFrameworkFeature, "Enabled"));
        var roles = Snapshot(SupplementalOsSource.ServerRole, new SupplementalOsFact(SupplementalOsItem.WebServerRole, "NotInstalled"));
        var region = Snapshot(SupplementalOsSource.Regional, new(SupplementalOsItem.FormattingCulture, "fa-IR"),
            new(SupplementalOsItem.TimeZoneOffsetMinutes, "210"));
        var system = Snapshot(SupplementalOsSource.System, new(SupplementalOsItem.FirmwareMode, "UEFI"),
            new(SupplementalOsItem.PageSizeBytes, "4096"));
        Collection Project(SupplementalOsSource[] selected, params SuppliedSupplementalOsInventory[] sources) =>
            ApprovedOsSupplementalInventory.Project(scope, selected, sources, now);
        Observation Get(Collection report, string entity, string field) => report.Observations.Single(row =>
            row.Entity == "os.supplemental." + entity && row.Field == field);

        var valid = Project(all, rt, sdk, features, roles, region, system);
        check(valid.Status == RunStatus.Success &&
            Get(valid, "Runtime.DotNet", "validVersionCount").Value is 2 &&
            Get(valid, "Sdk.DotNetSdk", "observedVersion1").Value is "10.0.100" &&
            Get(valid, "OptionalFeature.NetFrameworkFeature", "observedValue").Value is "Enabled" &&
            Get(valid, "ServerRole.WebServerRole", "observedValue").Value is "NotInstalled" &&
            Get(valid, "Regional.TimeZoneOffsetMinutes", "observedValue").Value is 210 &&
            Get(valid, "System.PageSizeBytes", "observedValue").Value is 4096 &&
            valid.Observations.All(row => row.ObservedAtUtc.Offset == TimeSpan.Zero),
            "Approved OS metadata distinguishes runtime, SDK, feature, role, region and system facts and normalizes timestamps.");
        var partial = Project(all, rt, sdk with { Scope = foreign }, features,
            roles with { Coverage = SupplementalOsCoverage.Denied, Facts = [] },
            region with { Coverage = SupplementalOsCoverage.Truncated }, system);
        check(partial.Status == RunStatus.Partial &&
            Get(partial, "Sdk", "sourceCoverage").Value is "NotCollected" &&
            Get(partial, "ServerRole", "observedFactCount").Value is null &&
            Get(partial, "Regional", "sourceCoverage").Value is "Truncated" &&
            Get(partial, "System.FirmwareMode", "observedValue").Value is "UEFI",
            "Foreign or denied evidence cannot fill another source; truncated and unrelated system facts stay independent.");
        var malformed = Project([SupplementalOsSource.Regional, SupplementalOsSource.System],
            Snapshot(SupplementalOsSource.Regional, new(SupplementalOsItem.FormattingCulture, "EMI_PRIVATE"),
                new(SupplementalOsItem.DotNetSdk, "10.0.100")),
            Snapshot(SupplementalOsSource.System, new(SupplementalOsItem.PageSizeBytes, "4096"),
                new(SupplementalOsItem.PageSizeBytes, "8192")));
        check(Get(malformed, "Regional", "rejectedFactCount").Value is 1 &&
            Get(malformed, "Regional.FormattingCulture", "observedValue").ValueStatus == "InvalidEvidence" &&
            Get(malformed, "System.PageSizeBytes", "observedValue").ValueStatus == "Ambiguous" &&
            Project([SupplementalOsSource.System], system, system).Observations.Any(row => row.Value is "Ambiguous"),
            "Ill-typed, conflicting and duplicated source evidence does not expose a fabricated setting.");
        var directory = Directory.CreateTempSubdirectory("emi-approved-os-inventory-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, valid.Status,
                [new(Guid.NewGuid(), new("02", "Operating system"), now, now, 0, valid)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("WebServerRole", StringComparison.Ordinal) && html.Contains("No live Windows collection", StringComparison.Ordinal) &&
                !html.Contains(scope.ToString("N"), StringComparison.Ordinal) && !json.Contains(scope.ToString("N"), StringComparison.Ordinal),
                "Validated reports expose selected OS facts without raw scope IDs or claims of live inventory.");
        }
        finally { directory.Delete(recursive: true); }
    }
}
