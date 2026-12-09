using System.Text.Json;
using System.Text.Json.Serialization;
using EMI.Application.Analysis;

internal static class LocalContainerEngineEvidenceTests
{
    internal static void Run(Action<bool, string> check)
    {
        var id = Guid.Parse("247a0feb-42f3-4848-bccf-92397390d34b");
        var otherId = Guid.Parse("956e3194-b535-4029-a724-d5d37b049f6c");
        const LocalContainerEngine podman = LocalContainerEngine.Podman;
        var scope = new LocalContainerEvidenceScope(id, podman);
        var version = new EngineVersionEvidence(id, podman, EngineVersionCoverage.Observed, new Version(5, 2, 1));
        var denied = new EngineDaemonEvidence(id, podman, EngineDaemonAccess.AccessDenied);

        check(LocalContainerEngineEvidence.Summarize(scope, version, denied) is
            { VersionCoverage: EngineVersionCoverage.Observed, DaemonAccess: EngineDaemonAccess.AccessDenied } known &&
            known.ObservedVersion == new Version(5, 2, 1),
            "An observed engine version does not imply access to its local daemon");
        check(LocalContainerEngineEvidence.Summarize(scope) is { ObservedVersion: null,
                VersionCoverage: EngineVersionCoverage.NotCollected, DaemonAccess: EngineDaemonAccess.NotAttempted } &&
            LocalContainerEngineEvidence.Summarize(scope,
                daemon: denied with { Access = EngineDaemonAccess.ObservedAccessible }) is
                { ObservedVersion: null, DaemonAccess: EngineDaemonAccess.ObservedAccessible },
            "Missing metadata is not an implicit version or denial; independent daemon evidence remains visible");
        // A negative-result fixture supplies only typed inputs. It has no daemon or environment adapter.
        var unsupportedProvider = LocalContainerEngineEvidence.Summarize(scope,
            new(id, podman, EngineVersionCoverage.AccessDenied),
            new(id, podman, EngineDaemonAccess.Unsupported));
        var deniedProvider = LocalContainerEngineEvidence.Summarize(scope,
            new(id, podman, EngineVersionCoverage.Unavailable),
            new(id, podman, EngineDaemonAccess.AccessDenied));
        check(unsupportedProvider is { VersionCoverage: EngineVersionCoverage.AccessDenied,
                ObservedVersion: null, DaemonAccess: EngineDaemonAccess.Unsupported } &&
            deniedProvider is { VersionCoverage: EngineVersionCoverage.Unavailable,
                ObservedVersion: null, DaemonAccess: EngineDaemonAccess.AccessDenied },
            "Negative observations for version and daemon are distinct and never imply permission or a discovered engine");

        var json = new JsonSerializerOptions(JsonSerializerDefaults.Web)
        {
            Converters = { new JsonStringEnumConverter() }
        };
        var shape = JsonSerializer.SerializeToElement(unsupportedProvider, json);
        check(shape.EnumerateObject().Select(item => item.Name).ToHashSet(StringComparer.Ordinal).SetEquals(
                ["engine", "versionCoverage", "observedVersion", "daemonAccess"]) &&
            shape.GetProperty("observedVersion").ValueKind == JsonValueKind.Null &&
            shape.GetProperty("daemonAccess").GetString() == "Unsupported" &&
            !shape.GetRawText().Contains(id.ToString(), StringComparison.OrdinalIgnoreCase),
            "Only the bounded negative-result contract can leave the fixture; no scope ID, environment or endpoint is emitted");

        check(Rejected(() => LocalContainerEngineEvidence.Summarize(scope, version with { AuthorizationScopeId = otherId })) &&
            Rejected(() => LocalContainerEngineEvidence.Summarize(scope, daemon: denied with { Engine = LocalContainerEngine.Docker })) &&
            Rejected(() => LocalContainerEngineEvidence.Summarize(scope, version with { Coverage = EngineVersionCoverage.AccessDenied })) &&
            Rejected(() => LocalContainerEngineEvidence.Summarize(scope with { AuthorizationScopeId = Guid.Empty })),
            "Different scopes, engines and contradictory evidence are rejected instead of merged");
    }

    private static bool Rejected(Action operation)
    {
        try { operation(); }
        catch (ArgumentException) { return true; }
        return false;
    }
}
