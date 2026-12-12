using EMI.Reporting;
using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;

internal static class WindowsLicenseTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        static Task<Collection> Read(uint? value) =>
            new WindowsLicenseCollector(() => true, () => value).CollectAsync(default);

        var recognized = await Read(7);
        check(recognized.Status == RunStatus.Partial &&
            recognized.Observations.Single() is { Field: "editionSku", Value: 7u, Source: "GetProductInfo" },
            "Edition SKU keeps its numeric Windows provenance without implying activation");
        var future = await Read(0x1234);
        check(future.Observations.Single().Value is 0x1234u, "New nonzero SKU codes remain observable");

        var undefined = await Read(0);
        var unlicensed = await Read(0xABCDABCD);
        var unavailable = await Read(null);
        check(undefined.Observations.Single() is { Value: null, ValueStatus: "Unresolved" } &&
            unlicensed.Observations.Single() is { Value: null, ValueStatus: "Unresolved" } &&
            unavailable.Observations.Single() is { Value: null, ValueStatus: "NotAccessible" },
            "PRODUCT_UNDEFINED and failed reads remain distinct");

        static Task<Collection> ReadActivation(uint? sku, WindowsActivationEvidence? evidence) =>
            new WindowsLicenseCollector(() => true, () => sku, () => evidence).CollectAsync(default);
        static Observation Activation(Collection collection) => collection.Observations.Single(item =>
            item.Entity == "windowsLicense.activation" && item.Field == "activationState");
        var activatedWithoutEdition = await ReadActivation(null,
            new(WindowsLicensingCoverage.Observed, WindowsActivationState.Activated));
        var notActivatedWithEdition = await ReadActivation(7,
            new(WindowsLicensingCoverage.Observed, WindowsActivationState.NotActivated));
        check(Activation(activatedWithoutEdition) is { Value: "Activated", ValueStatus: "Present" } &&
            activatedWithoutEdition.Observations.Single(item => item.Field == "editionSku").Value is null &&
            Activation(notActivatedWithEdition) is { Value: "NotActivated", ValueStatus: "Present" } &&
            notActivatedWithEdition.Observations.Single(item => item.Field == "editionSku").Value is 7u,
            "Scoped activation and observed Windows edition are independent inputs");
        check(Activation(await ReadActivation(7, new(WindowsLicensingCoverage.AccessDenied))) is
                { Value: null, ValueStatus: "NotAccessible" } &&
            Activation(await ReadActivation(7, new(WindowsLicensingCoverage.NotCollected))) is
                { Value: null, ValueStatus: "NotCollected" } &&
            Activation(await ReadActivation(7, null)) is { Value: null, ValueStatus: "Unresolved" },
            "Denied, uncollected and unresolved activation do not imply unactivated");
        check(Activation(await ReadActivation(7, new(WindowsLicensingCoverage.AccessDenied,
                WindowsActivationState.Activated))) is { Value: null, ValueStatus: "Unresolved" } &&
            Activation(await ReadActivation(7, new(WindowsLicensingCoverage.Observed,
                (WindowsActivationState)99))) is { Value: null, ValueStatus: "Unresolved" },
            "Contradictory or invalid activation evidence fails closed");

        static Observation Channel(Collection collection) => collection.Observations.Single(item =>
            item.Entity == "windowsLicense.licensing" && item.Field == "licenseChannel");
        foreach (var (code, expected) in new (uint, string)[]
        {
            (0, "NotActivated"), (1, "Activated"), (2, "InitialGracePeriod"),
            (3, "OutOfToleranceGrace"), (4, "NonGenuineGrace"),
            (5, "Notification"), (6, "ExtendedGrace")
        })
        {
            var result = await ReadActivation(7, WindowsActivationEvidence.FromProductLicenseStatus(
                WindowsLicensingCoverage.Observed, code));
            check(Activation(result) is { ValueStatus: "Present" } state && Equals(state.Value, expected),
                "Each documented product license status retains its own normalized state");
        }
        foreach (uint? code in new uint?[] { null, 7, uint.MaxValue })
        {
            var result = await ReadActivation(7, WindowsActivationEvidence.FromProductLicenseStatus(
                WindowsLicensingCoverage.Observed, code));
            check(Activation(result) is { Value: null, ValueStatus: "Unresolved" },
                "Unknown product status is never treated as unlicensed");
        }
        var approvedChannel = new WindowsLicenseChannelEvidence(
            WindowsLicensingCoverage.Observed, WindowsLicenseChannel.Retail);
        var contradictory = await ReadActivation(7, WindowsActivationEvidence.FromProductLicenseStatus(
            WindowsLicensingCoverage.AccessDenied, 1, approvedChannel));
        check(Activation(contradictory) is { Value: null, ValueStatus: "Unresolved" } &&
            Channel(contradictory) is { Value: "Retail", ValueStatus: "Present" },
            "Contradictory status input does not erase independently supplied channel evidence");
        check(Activation(await ReadActivation(7, WindowsActivationEvidence.FromProductLicenseStatus(
            WindowsLicensingCoverage.AccessDenied, null))) is { Value: null, ValueStatus: "NotAccessible" } &&
            Activation(await ReadActivation(7, WindowsActivationEvidence.FromProductLicenseStatus(
                WindowsLicensingCoverage.NotCollected, null))) is { Value: null, ValueStatus: "NotCollected" },
            "Denied and uncollected numeric status remain distinct");

        foreach (var (description, expected) in new (string, WindowsLicenseChannel)[]
        {
            ("Windows Operating System, RETAIL channel", WindowsLicenseChannel.Retail),
            ("Windows Operating System, OEM_DM channel", WindowsLicenseChannel.Oem),
            ("Windows Operating System, VOLUME_MAK channel", WindowsLicenseChannel.Volume)
        })
            check(WindowsLicenseCollector.NormalizeChannel(description) is
                { Coverage: WindowsLicensingCoverage.Observed } value && value.Channel == expected,
                "Only recognized product-channel declarations are projected.");
        check(WindowsLicenseCollector.NormalizeChannel("arbitrary provider text") is
                { Coverage: WindowsLicensingCoverage.Unavailable, Channel: null } &&
            WindowsLicenseCollector.NormalizeChannel(new string('A', 513)).Channel is null,
            "Unknown and oversized provider descriptions do not leak or imply a channel.");
        var selected = WindowsLicenseCollector.SelectProductEvidence([(1u, approvedChannel)]);
        check(selected.State == WindowsActivationState.Activated && selected.Licensing == approvedChannel &&
            WindowsLicenseCollector.SelectProductEvidence([]).State is null &&
            WindowsLicenseCollector.SelectProductEvidence([(1u, approvedChannel), (1u, approvedChannel)]).State is null,
            "Zero or multiple matching licensing products do not establish current activation.");
        var fixedClock = new LicensingFixtureClock(new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero));
        var approvalStart = fixedClock.GetUtcNow();
        var approvalEnd = approvalStart.AddMinutes(1);
        int nativeCalls = 0;
        WindowsActivationEvidence Provider(CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            nativeCalls++;
            return selected;
        }
        check(WindowsLicenseCollector.ReadScopedActivation(approvalStart, approvalEnd, fixedClock, Provider, default)
            .State == WindowsActivationState.Activated && nativeCalls == 1,
            "An active approval permits the local metadata provider.");
        fixedClock.Utc = approvalEnd;
        check(WindowsLicenseCollector.ReadScopedActivation(approvalStart, approvalEnd, fixedClock, Provider, default)
            .Coverage == WindowsLicensingCoverage.NotCollected && nativeCalls == 1,
            "Expired approval does not call the metadata provider.");
        fixedClock.Utc = approvalStart;
        var late = WindowsLicenseCollector.ReadScopedActivation(approvalStart, approvalEnd, fixedClock, _ =>
        {
            fixedClock.Utc = approvalEnd;
            return selected;
        }, default);
        check(late.Coverage == WindowsLicensingCoverage.NotCollected && late.State is null,
            "Approval expiry during acquisition suppresses licensing results.");

        var channelWithoutActivation = await ReadActivation(null, new(WindowsLicensingCoverage.Unavailable,
            Licensing: new(WindowsLicensingCoverage.Observed, WindowsLicenseChannel.Volume)));
        check(Channel(channelWithoutActivation) is { Value: "Volume", ValueStatus: "Present",
                Source: "Supplied normalized licensing metadata" } &&
            Activation(channelWithoutActivation) is { Value: null, ValueStatus: "Unresolved" } &&
            channelWithoutActivation.Observations.Single(item => item.Field == "editionSku").Value is null,
            "An observed license channel neither requires nor implies an edition or activation state");

        foreach (var (licensing, status) in new (WindowsLicenseChannelEvidence, string)[]
        {
            (new(WindowsLicensingCoverage.AccessDenied), "NotAccessible"),
            (new(WindowsLicensingCoverage.NotCollected), "NotCollected"),
            (new(WindowsLicensingCoverage.Unavailable), "Unresolved"),
            (new(WindowsLicensingCoverage.AccessDenied, WindowsLicenseChannel.Retail), "Unresolved"),
            (new(WindowsLicensingCoverage.Observed, (WindowsLicenseChannel)99), "Unresolved")
        })
        {
            var result = await ReadActivation(7, new(WindowsLicensingCoverage.Observed,
                WindowsActivationState.Activated, licensing));
            check(Channel(result) is { Value: null } channel && channel.ValueStatus == status &&
                Activation(result) is { Value: "Activated", ValueStatus: "Present" },
                "License channel denial and uncertainty preserve independent activation evidence");
        }

        check(recognized.Observations.Single() is { Classification: DataClassification.Internal } &&
            channelWithoutActivation.Observations.Single(item => item.Field == "editionSku") is
                { Classification: DataClassification.Internal },
            "Edition-only evidence remains internal, even when supplied licensing makes the report restricted");
        check(Activation(channelWithoutActivation).Classification == DataClassification.Restricted &&
            Channel(channelWithoutActivation).Classification == DataClassification.Restricted &&
            Channel(activatedWithoutEdition) is { Value: null, ValueStatus: "NotCollected", Classification: DataClassification.Restricted },
            "Supplied channel and activation keep independent restricted labels, including an uncollected channel");

        var expiryAt = new DateTimeOffset(2028, 3, 5, 8, 15, 0, TimeSpan.FromHours(2));
        var entitlement = new WindowsEntitlementEvidence(WindowsLicensingCoverage.Observed,
            WindowsEntitlementRecord.Recorded, new(WindowsLicensingCoverage.Observed, expiryAt));
        static Task<Collection> ReadEntitlement(WindowsEntitlementEvidence? evidence) =>
            new WindowsLicenseCollector(() => true, () => 7, readApprovedEntitlement: () => evidence)
                .CollectAsync(default);
        static Observation Entitlement(Collection value, string field) =>
            value.Observations.Single(item => item.Entity == "windowsLicense.entitlement" && item.Field == field);

        var recorded = await ReadEntitlement(entitlement);
        check(Entitlement(recorded, "suppliedEntitlementRecord") is
                { Value: "Recorded", ValueStatus: "Present", EvidenceType: "Observed" } &&
            Entitlement(recorded, "suppliedExpiryUtc") is { Value: DateTimeOffset visible, ValueStatus: "Present" } &&
            visible.Offset == TimeSpan.Zero && visible == expiryAt &&
            recorded.Observations.All(item => item.Field != "activationState"),
            "Supplied entitlement expiry uses UTC and neither requires nor infers activation");
        var noRecord = await ReadEntitlement(new(WindowsLicensingCoverage.Observed,
            WindowsEntitlementRecord.NoRecordInSuppliedScope));
        check(Entitlement(noRecord, "suppliedEntitlementRecord").Value is "NoRecordInSuppliedScope" &&
            Entitlement(noRecord, "suppliedExpiryUtc").ValueStatus == "NotCollected" &&
            noRecord.Coverage.Contains("does not determine legal compliance", StringComparison.Ordinal),
            "No record in supplied scope implies neither unlimited validity nor a legal conclusion");
        var denied = await ReadEntitlement(new(WindowsLicensingCoverage.AccessDenied));
        check(Entitlement(denied, "suppliedEntitlementRecord") is { Value: null, ValueStatus: "NotAccessible" } &&
            Entitlement(await ReadEntitlement(null), "suppliedEntitlementRecord") is
                { Value: null, ValueStatus: "Unresolved" },
            "Denied and absent entitlement observations are distinct from an observed absence");
        check(Entitlement(await ReadEntitlement(entitlement with
            { Expiry = new(WindowsLicensingCoverage.AccessDenied) }), "suppliedExpiryUtc") is
                { Value: null, ValueStatus: "NotAccessible" } &&
            Entitlement(await ReadEntitlement(entitlement with { Expiry = null }), "suppliedExpiryUtc") is
                { Value: null, ValueStatus: "NotCollected" },
            "No expiry metadata does not invent a date or an unlimited duration");
        check(Entitlement(await ReadEntitlement(entitlement with { Record = WindowsEntitlementRecord.NoRecordInSuppliedScope }),
                "suppliedExpiryUtc") is { Value: null, ValueStatus: "Unresolved" } &&
            Entitlement(await ReadEntitlement(entitlement with
                { Expiry = new(WindowsLicensingCoverage.Observed, default(DateTimeOffset)) }),
                "suppliedExpiryUtc") is { Value: null, ValueStatus: "Unresolved" },
            "Contradictory or invalid dates are not exposed");
        check(recorded.Observations.Where(item => item.Entity == "windowsLicense.entitlement").Count(item =>
            item.Classification == DataClassification.Restricted) == 2 &&
            recognized.Observations.Count == 1, "Entitlement is restricted and not collected by default");
        var canceledSourceInvoked = false;
        using (var cancellation = new CancellationTokenSource())
        {
            cancellation.Cancel();
            try
            {
                await new WindowsLicenseCollector(() => true, () => 7, readApprovedEntitlement: () =>
                    { canceledSourceInvoked = true; return entitlement; }).CollectAsync(cancellation.Token);
                check(false, "Canceled entitlement collection must throw");
            }
            catch (OperationCanceledException)
            {
                check(!canceledSourceInvoked, "Cancellation occurs before consulting supplied evidence");
            }
        }

        var reportTime = DateTimeOffset.UnixEpoch.AddDays(1);
        var directory = Directory.CreateTempSubdirectory("emi-licensing-report-");
        try
        {
            var descriptor = new CollectorDescriptor("37", "Licenses");
            var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", reportTime, reportTime,
                RunStatus.Partial, [new(Guid.NewGuid(), descriptor, reportTime, reportTime, 0, channelWithoutActivation with
                    { Observations = channelWithoutActivation.Observations.Concat(recorded.Observations.Where(
                        item => item.Entity == "windowsLicense.entitlement")).ToArray() })]);
            ReportWriter.Write(report, directory);
            var snapshot = ReportValidator.LoadSnapshot(directory);
            check(snapshot is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                snapshot.Report?.Runs.SingleOrDefault()?.Result.Observations.Single(item => item.Field == "licenseChannel")
                    .Classification == DataClassification.Restricted &&
                snapshot.Report?.Runs.SingleOrDefault()?.Result.Observations.Single(item => item.Field == "suppliedExpiryUtc")
                    .Classification == DataClassification.Restricted,
                "The standard validated JSON bundle retains the restricted classification");
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            check(html.Contains("Classification: Restricted", StringComparison.Ordinal) &&
                html.Contains("licenseChannel", StringComparison.Ordinal) &&
                html.Contains("suppliedExpiryUtc", StringComparison.Ordinal) &&
                html.Contains("not a legal compliance determination", StringComparison.Ordinal) &&
                !html.Contains("productKey", StringComparison.OrdinalIgnoreCase),
                "The standard HTML output marks the bundle without adding secret identifiers");
        }
        finally { directory.Delete(recursive: true); }

        var unsupported = new WindowsLicenseCollector(() => false, () => throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "37") is WindowsLicenseCollector,
            "Module 37 is independently registered and platform-guarded");
    }
    private sealed class LicensingFixtureClock(DateTimeOffset utc) : TimeProvider
    {
        public DateTimeOffset Utc { get; set; } = utc;
        public override DateTimeOffset GetUtcNow() => Utc;
    }
}
