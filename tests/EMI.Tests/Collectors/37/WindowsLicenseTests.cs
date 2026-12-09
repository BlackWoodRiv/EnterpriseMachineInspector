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
            new(WindowsActivationCoverage.Observed, WindowsActivationState.Activated));
        var notActivatedWithEdition = await ReadActivation(7,
            new(WindowsActivationCoverage.Observed, WindowsActivationState.NotActivated));
        check(Activation(activatedWithoutEdition) is { Value: "Activated", ValueStatus: "Present" } &&
            activatedWithoutEdition.Observations.Single(item => item.Field == "editionSku").Value is null &&
            Activation(notActivatedWithEdition) is { Value: "NotActivated", ValueStatus: "Present" } &&
            notActivatedWithEdition.Observations.Single(item => item.Field == "editionSku").Value is 7u,
            "Scoped activation and observed Windows edition are independent inputs");
        check(Activation(await ReadActivation(7, new(WindowsActivationCoverage.AccessDenied))) is
                { Value: null, ValueStatus: "NotAccessible" } &&
            Activation(await ReadActivation(7, new(WindowsActivationCoverage.NotCollected))) is
                { Value: null, ValueStatus: "NotCollected" } &&
            Activation(await ReadActivation(7, null)) is { Value: null, ValueStatus: "Unresolved" },
            "Denied, uncollected and unresolved activation do not imply unactivated");
        check(Activation(await ReadActivation(7, new(WindowsActivationCoverage.AccessDenied,
                WindowsActivationState.Activated))) is { Value: null, ValueStatus: "Unresolved" } &&
            Activation(await ReadActivation(7, new(WindowsActivationCoverage.Observed,
                (WindowsActivationState)99))) is { Value: null, ValueStatus: "Unresolved" },
            "Contradictory or invalid activation evidence fails closed");

        var unsupported = new WindowsLicenseCollector(() => false, () => throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "37") is WindowsLicenseCollector,
            "Module 37 is independently registered and platform-guarded");
    }
}
