using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;

internal static class WindowsVirtualizationTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        var requests = new List<uint>();
        var collector = new WindowsVirtualizationCollector(() => true, feature =>
        {
            requests.Add(feature);
            return feature == WindowsVirtualizationCollector.FirmwareVirtualization;
        });

        var result = await collector.CollectAsync(default);
        check(result.Status == RunStatus.Partial && requests.SequenceEqual(new uint[] { 20, 21 }),
            "The collector queries only the documented processor capabilities");
        var fields = result.Observations.ToDictionary(item => item.Field);
        check(fields["firmwareVirtualizationReported"] is { Value: true, EvidenceType: "Observed" } &&
            fields["secondLevelAddressTranslationReported"] is { Value: false, ValueStatus: "Present" },
            "Reported feature absence remains an observed false, without inferring VM identity");

        var unsupported = new WindowsVirtualizationCollector(() => false, _ => throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "28") is WindowsVirtualizationCollector,
            "Module 28 is independently registered and platform-guarded");
    }
}
