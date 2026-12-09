using EMI.Domain;
using EMI.Infrastructure.Windows.Collectors;

using Policy = EMI.Infrastructure.Windows.Collectors.WindowsLocalGroupCollector.LocalAccountPolicyEvidence;
using Coverage = EMI.Infrastructure.Windows.Collectors.WindowsLocalGroupCollector.LocalAccountPolicyCoverage;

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

        static async Task<Collection> SamplePolicy(Policy policy) =>
            await new WindowsLocalGroupCollector(() => true,
                _ => new WindowsLocalGroupCollector.GroupSnapshot([], "NotAccessible"), policy).CollectAsync(default);
        static Observation PolicyField(Collection sampled, string field) =>
            sampled.Observations.Single(item => item.Entity == "localAccountPolicy.supplied" && item.Field == field);

        var configured = await SamplePolicy(new(Coverage.Observed, 0, 14));
        check(PolicyField(configured, "configuredPasswordHistoryEntries") is
                { Value: 0u, ValueStatus: "Present", Unit: "count", Classification: DataClassification.Restricted } &&
            PolicyField(configured, "configuredMinimumPasswordLength") is { Value: 14u, Unit: "characters" } &&
            configured.Observations.Single(item => item.Field == "observedGroupCount").ValueStatus == "NotAccessible",
            "A declared zero history and a denied group sample are separate from typed local policy evidence");
        check(PolicyField(await SamplePolicy(new(Coverage.AccessDenied)), "configuredPasswordHistoryEntries") is
                { Value: null, ValueStatus: "NotAccessible" } &&
            PolicyField(await SamplePolicy(new(Coverage.Unsupported)), "configuredMinimumPasswordLength") is
                { Value: null, ValueStatus: "NotSupported" } &&
            PolicyField(await SamplePolicy(new(Coverage.AccessDenied, 6)), "configuredPasswordHistoryEntries") is
                { Value: null, ValueStatus: "Unresolved" } &&
            PolicyField(await SamplePolicy(new(Coverage.Observed)), "configuredMinimumPasswordLength") is
                { Value: null, ValueStatus: "Missing" },
            "Denied, unsupported and conflicting declarations cannot become an apparent password policy");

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
