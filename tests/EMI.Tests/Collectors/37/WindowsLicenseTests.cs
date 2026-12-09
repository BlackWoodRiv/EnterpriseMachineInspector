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

        var unsupported = new WindowsLicenseCollector(() => false, () => throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "37") is WindowsLicenseCollector,
            "Module 37 is independently registered and platform-guarded");
    }
}
