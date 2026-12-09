using EMI.Domain;
using EMI.Infrastructure.Windows.Collectors;

using Policy = EMI.Infrastructure.Windows.Collectors.WindowsLocalGroupCollector.LocalAccountPolicyEvidence;
using Coverage = EMI.Infrastructure.Windows.Collectors.WindowsLocalGroupCollector.LocalAccountPolicyCoverage;
using UserFlags = EMI.Infrastructure.Windows.Collectors.WindowsLocalGroupCollector.LocalUserFlags;
using UserFlagSample = EMI.Infrastructure.Windows.Collectors.WindowsLocalGroupCollector.LocalUserFlagSample;
using UserFlagCoverage = EMI.Infrastructure.Windows.Collectors.WindowsLocalGroupCollector.LocalUserFlagCoverage;
using StateFlags = EMI.Infrastructure.Windows.Collectors.WindowsLocalGroupCollector.LocalUserStateFlags;

internal static class WindowsLocalGroupTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        await CheckUserFlagsAsync(check);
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

    private static async Task CheckUserFlagsAsync(Action<bool, string> check)
    {
        static Task<Collection> Sample(UserFlagSample sample) => new WindowsLocalGroupCollector(() => true,
            _ => new WindowsLocalGroupCollector.GroupSnapshot([], "NotAccessible"), suppliedUserFlags: sample)
            .CollectAsync(default);
        static Observation Find(Collection report, string field) =>
            report.Observations.Single(item => item.Entity == "localUsers.supplied" && item.Field == field);
        const StateFlags disabled = StateFlags.Disabled;
        const StateFlags locked = StateFlags.Locked;
        const StateFlags both = disabled | locked;
        var partial = await Sample(new(UserFlagCoverage.Partial, [
            new(both, both), new(both, disabled), new(both, locked), new(disabled, 0), new(locked, 0), new(0, 0)
        ]));
        check(Find(partial, "sampleCoverage") is { Value: "Partial" } &&
            Find(partial, "sampledUserRows") is { Value: 6, Unit: "count" } &&
            Find(partial, "observedDisabledRows") is { Value: 2 } &&
            Find(partial, "observedNotDisabledRows") is { Value: 2 } &&
            Find(partial, "disabledFlagUnknownRows") is { Value: 2 } &&
            Find(partial, "observedLockedRows") is { Value: 2 } &&
            Find(partial, "observedNotLockedRows") is { Value: 2 } &&
            Find(partial, "lockoutFlagUnknownRows") is { Value: 2 },
            "Disabled and locked counts have independent unknown coverage and can both apply to the same row");
        check(partial.Observations.Single(item => item.Entity == "localGroups") is
                { Value: null, ValueStatus: "NotAccessible" } &&
            partial.Observations.Where(item => item.Entity == "localUsers.supplied")
                .All(item => item.Classification == DataClassification.Restricted && item.Value is string or int),
            "Supplied user flags preserve group coverage and expose only classified counts and coverage");
        var denied = await Sample(new(UserFlagCoverage.AccessDenied, []));
        var empty = await Sample(new(UserFlagCoverage.Observed, []));
        check(Find(denied, "sampledUserRows") is { Value: null, ValueStatus: "NotAccessible" } &&
            Find(empty, "sampledUserRows") is { Value: 0, ValueStatus: "Present" },
            "Access denial differs from an observed empty account sample");
        var mismatched = await Sample(new(UserFlagCoverage.Observed, [new(disabled, locked)]));
        var unexpected = await Sample(new(UserFlagCoverage.Partial, [new((StateFlags)1, 0)]));
        var deniedWithRows = await Sample(new(UserFlagCoverage.AccessDenied, [new(both, 0)]));
        check(new[] { mismatched, unexpected, deniedWithRows }.All(report =>
                Find(report, "sampleCoverage") is { Value: "InvalidEvidence" } &&
                Find(report, "observedLockedRows") is { Value: null, ValueStatus: "Unresolved" }),
            "Contradictory samples cannot produce apparent known account state");
        var excessive = await Sample(new(UserFlagCoverage.Observed,
            Enumerable.Repeat(new UserFlags(both, 0), WindowsLocalGroupCollector.MaximumUserRows + 1).ToArray()));
        check(Find(excessive, "sampleCoverage") is { Value: "LimitExceeded" } &&
            Find(excessive, "sampledUserRows") is { Value: null, ValueStatus: "Unresolved" },
            "Excessive account flag samples expose the limit without partial counts");
    }
}
