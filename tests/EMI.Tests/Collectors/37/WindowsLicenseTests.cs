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

        var reportTime = DateTimeOffset.UnixEpoch.AddDays(1);
        var directory = Directory.CreateTempSubdirectory("emi-licensing-report-");
        try
        {
            var descriptor = new CollectorDescriptor("37", "Licenses");
            var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", reportTime, reportTime,
                RunStatus.Partial, [new(Guid.NewGuid(), descriptor, reportTime, reportTime, 0, channelWithoutActivation)]);
            ReportWriter.Write(report, directory);
            var snapshot = ReportValidator.LoadSnapshot(directory);
            check(snapshot is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                snapshot.Report?.Runs.SingleOrDefault()?.Result.Observations.Single(item => item.Field == "licenseChannel")
                    .Classification == DataClassification.Restricted,
                "The standard validated JSON bundle retains the restricted classification");
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            check(html.Contains("Classification: Restricted", StringComparison.Ordinal) &&
                html.Contains("licenseChannel", StringComparison.Ordinal) &&
                !html.Contains("productKey", StringComparison.OrdinalIgnoreCase),
                "The standard HTML output marks the bundle without adding secret identifiers");
        }
        finally { directory.Delete(recursive: true); }

        var unsupported = new WindowsLicenseCollector(() => false, () => throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "37") is WindowsLicenseCollector,
            "Module 37 is independently registered and platform-guarded");
    }
}
