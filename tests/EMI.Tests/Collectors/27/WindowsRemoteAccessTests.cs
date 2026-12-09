using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;

internal static class WindowsRemoteAccessTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        int queriedPort = 0;
        var collector = new WindowsRemoteAccessCollector(() => true, (path, name) => (path, name) switch
        {
            (WindowsRemoteAccessCollector.LocalSettings, "fDenyTSConnections") => 0,
            (WindowsRemoteAccessCollector.PolicySettings, "fDenyTSConnections") => 1,
            (WindowsRemoteAccessCollector.LocalListener, "UserAuthentication") => 1,
            (WindowsRemoteAccessCollector.LocalListener, "PortNumber") => 3390,
            _ => null
        }, port =>
        {
            queriedPort = port;
            return true;
        });

        var result = await collector.CollectAsync(default);
        static Observation Find(Collection collection, string entity, string field) =>
            collection.Observations.Single(item => item.Entity == entity && item.Field == field);

        check(result.Status == RunStatus.Partial &&
            Find(result, "rdp.local", "denyConnections") is { Value: false, ValueStatus: "Present" } &&
            Find(result, "rdp.policy", "denyConnections") is { Value: true, ValueStatus: "Present" },
            "Local and policy flags stay separate when they disagree");
        check(Find(result, "rdp.local", "configuredPort") is { Value: 3390, EvidenceType: "Configured" } port &&
            port.Source.EndsWith(@"RDP-Tcp\PortNumber", StringComparison.Ordinal) &&
            result.Observations.All(item => item.Classification == DataClassification.Restricted),
            "Configured port has registry provenance and all configuration values are Restricted");
        check(Find(result, "rdp.local", "requireNetworkLevelAuthentication").Value is true &&
            Find(result, "rdp.policy", "requireNetworkLevelAuthentication") is { Value: null, ValueStatus: "Missing" },
            "An absent Group Policy flag is not an implicit false");

        check(queriedPort == 3390 &&
            Find(result, "rdp.local", "configuredPortTcpListening") is { Value: true, EvidenceType: "Observed" } &&
            Find(result, "rdp.local", "remoteReachability") is { Value: null, ValueStatus: "NotVerified", EvidenceType: "NotChecked" },
            "A local same-port listener is distinct from configuration and never verifies remote reachability");

        var noMatch = await new WindowsRemoteAccessCollector(() => true,
            (_, name) => name == "PortNumber" ? 3390 : null, _ => false).CollectAsync(default);
        check(Find(noMatch, "rdp.local", "configuredPortTcpListening") is { Value: false, ValueStatus: "Present" } &&
            Find(noMatch, "rdp.local", "remoteReachability") is { Value: null, ValueStatus: "NotVerified", EvidenceType: "NotChecked" },
            "A successful local snapshot with no same-port listener is an observed false, not a remote conclusion");
        var snapshotDenied = await new WindowsRemoteAccessCollector(() => true,
            (_, name) => name == "PortNumber" ? 3390 : null, _ => throw new UnauthorizedAccessException())
            .CollectAsync(default);
        check(Find(snapshotDenied, "rdp.local", "configuredPortTcpListening") is { Value: null, ValueStatus: "NotAccessible" },
            "An inaccessible local listener snapshot cannot be reported as a negative observation");

        var faulty = new WindowsRemoteAccessCollector(() => true, (_, name) => name switch
        {
            "PortNumber" => 65536,
            "UserAuthentication" => 2,
            _ => throw new UnauthorizedAccessException()
        }, _ => throw new InvalidOperationException("No valid configured port."));
        var partial = await faulty.CollectAsync(default);
        check(Find(partial, "rdp.local", "configuredPort").ValueStatus == "Unresolved" &&
            Find(partial, "rdp.local", "requireNetworkLevelAuthentication").ValueStatus == "Unresolved" &&
            Find(partial, "rdp.policy", "denyConnections").ValueStatus == "NotAccessible" &&
            Find(partial, "rdp.local", "configuredPortTcpListening") is { Value: null, ValueStatus: "Unresolved" },
            "Invalid values and unreadable policy remain explicit and independent");

        var unsupported = new WindowsRemoteAccessCollector(() => false,
            (_, _) => throw new InvalidOperationException(), _ => throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "27") is WindowsRemoteAccessCollector,
            "Module 27 is registered and guarded on unsupported platforms");
    }
}
