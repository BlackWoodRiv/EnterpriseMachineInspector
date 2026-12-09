using EMI.Domain;
using EMI.Infrastructure.Windows.Collectors;

internal static class WindowsLocalGroupTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        var collector = new WindowsLocalGroupCollector(() => true,
            _ => new WindowsLocalGroupCollector.GroupSnapshot(["Zeta", "Administrateurs"], "Present", Truncated: true));
        var result = await collector.CollectAsync(default);
        check(result.Status == RunStatus.Partial && result.ErrorCode == "LocalGroupInventoryLimit" &&
            result.Observations is
            [
                { Field: "observedGroupCount", Value: 2, Unit: "count", ValueStatus: "Present" },
                { Entity: "localGroup:Administrateurs", Field: "localGroupName", Value: "Administrateurs" },
                { Value: "Zeta" }
            ] && result.Observations.All(item => item.Classification == DataClassification.Restricted),
            "Local group inventory preserves localized names and records page limits and classification");

        var denied = new WindowsLocalGroupCollector(() => true,
            _ => new WindowsLocalGroupCollector.GroupSnapshot([], "NotAccessible"));
        var deniedResult = await denied.CollectAsync(default);
        check(deniedResult.Observations is [{ Value: null, ValueStatus: "NotAccessible" }],
            "Denied local group enumeration does not report an empty group database");

        var unsupported = new WindowsLocalGroupCollector(() => false, _ => throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported,
            "Local group inventory avoids NetAPI when Windows is unavailable");
        try
        {
            await unsupported.CollectAsync(new CancellationToken(canceled: true));
            check(false, "Local group inventory propagates cancellation");
        }
        catch (OperationCanceledException)
        {
            check(true, "Local group inventory propagates cancellation");
        }
    }
}
