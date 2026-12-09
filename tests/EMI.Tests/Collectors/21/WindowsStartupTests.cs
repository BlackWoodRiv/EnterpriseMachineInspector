using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;

internal static class WindowsStartupTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        var collector = new WindowsStartupCollector(() => true, source =>
        {
            if (source.Path.EndsWith(@"\RunOnce", StringComparison.Ordinal))
                return source.IsCurrentUser ? [] : null;
            if (source.IsCurrentUser)
                return ["Fixture", ""];
            if (source.Use64BitView)
                return ["Fixture"];
            throw new UnauthorizedAccessException();
        }, true);

        var result = await collector.CollectAsync(default);
        var names = result.Observations.Where(item => item.Field == "registrationName").ToArray();
        check(result.Status == RunStatus.Partial && names.Length == 2 &&
            names.All(item => item.Value is "Fixture" && item.Classification == DataClassification.Restricted) &&
            names.Select(item => item.Source).Distinct().Count() == 2,
            "Named startup registrations retain separate user and machine sources without command data");
        var counts = result.Observations.Where(item => item.Field == "registrationCount").ToArray();
        check(counts.Any(item => item is { Value: null, ValueStatus: "NotAccessible" }) &&
            counts.Any(item => item is { Value: null, ValueStatus: "Missing" }) &&
            counts.Any(item => item is { Value: 0, ValueStatus: "Present" }),
            "Inaccessible, missing and empty sources remain distinct");

        Observation ViewCount(string scope, string field) => result.Observations.Single(item =>
            item.Entity == "startup:" + scope + "Coverage" && item.Field == field);
        check(ViewCount("machine", "populatedViews").Value is 1 &&
            ViewCount("machine", "deniedViews").Value is 1 &&
            ViewCount("machine", "missingViews").Value is 2 &&
            ViewCount("machine", "emptyViews").Value is 0 &&
            ViewCount("currentUser", "emptyViews") is { Value: 1, Classification: DataClassification.Restricted } &&
            ViewCount("currentUser", "populatedViews").Value is 1 &&
            ViewCount("currentUser", "deniedViews").Value is 0,
            "Named startup registration coverage distinguishes empty, absent and denied machine and user views");

        var many = new WindowsStartupCollector(() => true, source => source.IsCurrentUser ? null
            : Enumerable.Range(0, WindowsStartupCollector.MaximumNamesPerKey + 1)
                .Select(index => $"Fixture-{index}").ToArray(), false);
        var capped = await many.CollectAsync(default);
        check(capped.ErrorCode == "StartupInventoryLimit" &&
            capped.Observations.Count(item => item.Field == "registrationName") ==
                WindowsStartupCollector.MaximumNamesPerKey * 2,
            "The per-key startup registration limit is enforced");

        check(capped.Observations.Single(item =>
                item.Entity == "startup:machineCoverage" && item.Field == "truncatedViews").Value is 2 &&
            capped.Observations.Single(item =>
                item.Entity == "startup:currentUserCoverage" && item.Field == "missingViews").Value is 2,
            "Truncated startup views cannot also count as populated; independent missing views remain visible");

        var unsupported = new WindowsStartupCollector(() => false, _ => throw new InvalidOperationException(), true);
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "21") is WindowsStartupCollector,
            "Module 21 is independently registered and platform-guarded");
    }
}
