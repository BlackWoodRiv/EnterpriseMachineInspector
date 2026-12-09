using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;

internal static class WindowsRuntimeTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        static Task<Collection> Scan(Func<object?> read) =>
            new WindowsRuntimeCollector(() => true, read, (_, _) => null, false).CollectAsync(default);

        foreach (var (release, expected) in new[] { (533320, "4.8.1"), (533319, "4.8"), (461808, "4.7.2"), (600000, "4.8.1") })
        {
            var result = await Scan(() => release);
            var registered = result.Observations.Single(item => item.Field == "fullRelease");
            var version = result.Observations.Single(item => item.Field == "minimumVersion");
            check(result.Status == RunStatus.Partial && registered is { Value: int actual, EvidenceType: "Configured" } &&
                actual == release && version is { Value: string minimum, EvidenceType: "Inferred" } && minimum == expected,
                "Registered release and conservative version mapping remain distinct");
        }

        var noMapping = await Scan(() => 378388);
        check(noMapping.Observations.Single(item => item.Field == "minimumVersion") is { Value: null, ValueStatus: "Unresolved" },
            "Unknown release keeps its raw DWORD without inventing a version");

        foreach (var (read, expected) in new (Func<object?> Read, string Status)[]
        {
            (() => null, "Missing"), (() => "528040", "Unresolved"),
            (() => throw new UnauthorizedAccessException(), "NotAccessible")
        })
        {
            var result = await Scan(read);
            check(result.Observations.Single(item => item.Field == "fullRelease").ValueStatus == expected &&
                result.Observations.Any(item => item.Field == "framework" && item.Value is string),
                "Missing, malformed or denied registry evidence preserves current runtime facts");
        }

        var shared = new WindowsRuntimeCollector(() => true, () => null, (path, use64BitView) =>
        {
            if (path.EndsWith(@"x64\sharedfx\Microsoft.NETCore.App", StringComparison.Ordinal))
                return use64BitView ? ["10.0.2"] : ["10.0.2", "11.0.0-preview.1", "InstallLocation", "untrusted label"];
            if (path.EndsWith(@"arm64\sharedfx\Microsoft.AspNetCore.App", StringComparison.Ordinal))
                throw new UnauthorizedAccessException();
            return null;
        }, true);
        var sharedResult = await shared.CollectAsync(default);
        var versions = sharedResult.Observations.Where(item => item.Field == "registeredVersion").ToArray();
        check(versions.Count(item => item.Value is "10.0.2") == 2 &&
            versions.Any(item => item.Value is "11.0.0-preview.1") && versions.Length == 3 &&
            versions.Select(item => item.Source).Distinct().Count() == 2,
            "Version registrations retain architecture, framework and registry-view provenance without other registry names");
        check(sharedResult.Observations.Any(item => item.Field == "registrationCount" && item.ValueStatus == "Missing") &&
            sharedResult.Observations.Any(item => item.Field == "registrationCount" && item.ValueStatus == "NotAccessible"),
            "Missing and inaccessible shared runtime registrations remain distinct");

        var unsupported = new WindowsRuntimeCollector(() => false, () =>
            throw new InvalidOperationException("Unsupported platforms must not read the registry."),
            (_, _) => throw new InvalidOperationException(), true);
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "31") is WindowsRuntimeCollector,
            "Module 31 registers an independent platform-guarded collector");
    }
}
