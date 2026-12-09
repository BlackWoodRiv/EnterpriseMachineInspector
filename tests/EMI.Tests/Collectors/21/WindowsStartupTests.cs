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

        var many = new WindowsStartupCollector(() => true, source => source.IsCurrentUser ? null
            : Enumerable.Range(0, WindowsStartupCollector.MaximumNamesPerKey + 1)
                .Select(index => $"Fixture-{index}").ToArray(), false);
        var capped = await many.CollectAsync(default);
        check(capped.ErrorCode == "StartupInventoryLimit" &&
            capped.Observations.Count(item => item.Field == "registrationName") ==
                WindowsStartupCollector.MaximumNamesPerKey * 2,
            "The per-key startup registration limit is enforced");

        var unsupported = new WindowsStartupCollector(() => false, _ => throw new InvalidOperationException(), true);
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "21") is WindowsStartupCollector,
            "Module 21 is independently registered and platform-guarded");
    }
}
