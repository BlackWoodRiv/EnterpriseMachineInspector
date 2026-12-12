using EMI.Domain;
using EMI.Application.Analysis;
using EMI.Reporting;
using System.Text.Json;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;

internal static class WindowsRemoteAccessTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        CheckSuppliedPolicyCorrelation(check);
        await CheckWinRmAsync(check);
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

    private static async Task CheckWinRmAsync(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero);
        var clock = new WinRmFixtureClock(now);
        const string listener = """
            <Listener xmlns="http://schemas.microsoft.com/wbem/wsman/1/config/listener">
              <Transport>HTTPS</Transport><Port>5986</Port><Enabled>true</Enabled>
              <Address>EMI_PRIVATE_ADDRESS</Address>
            </Listener>
            """;
        const string auth = """
            <Auth xmlns="http://schemas.microsoft.com/wbem/wsman/1/config/service/auth">
              <Basic>false</Basic><Kerberos>true</Kerberos><Negotiate>true</Negotiate>
              <Certificate>false</Certificate><CredSSP>false</CredSSP>
            </Auth>
            """;
        var fields = ApprovedWinRmCollector.ProjectListener(listener, 0, now);
        check(fields.Any(r => r is { Field: "configuredTransport", Value: "HTTPS" }) &&
            fields.Any(r => r is { Field: "configuredPort", Value: 5986 }) &&
            fields.Any(r => r is { Field: "configuredEnabled", Value: true }) &&
            fields.All(r => r.Classification == DataClassification.Restricted && r.Value is not "EMI_PRIVATE_ADDRESS"),
            "WinRM listener declarations are restricted and omit raw addresses");
        var authFields = ApprovedWinRmCollector.ProjectAuth(auth, now);
        check(authFields.Length == 5 && authFields.Any(r => r is { Field: "configuredBasic", Value: false }) &&
            authFields.Any(r => r is { Field: "configuredKerberos", Value: true }), "Auth flags remain independent");
        foreach (string invalid in new[] { "<bad/>", "<!DOCTYPE x [<!ENTITY p SYSTEM 'file:///x'>]><x/>",
            new string('x', ApprovedWinRmCollector.MaximumXmlCharacters + 1) })
            check(ApprovedWinRmCollector.ProjectListener(invalid, 0, now).All(r => r.Value is null),
                "Malformed, foreign and over-budget XML cannot yield configuration values");
        var baseline = new WindowsRemoteAccessCollector(() => true, (_, _) => null, _ => false);
        var collector = new ApprovedWinRmCollector(baseline, now, clock, _ => [listener], _ => auth, _ => (true, false));
        var result = await collector.CollectAsync(default);
        check(result.Observations.Any(r => r is { Entity: "winrm.roles", Field: "remoteManagementUsersGroupPresent", Value: false }) &&
            result.Observations.Any(r => r is { Entity: "winrm.auth", Field: "sourceCoverage", Value: "Observed" }) &&
            result.Observations.Any(r => r is { Entity: "rdp.local", Field: "remoteReachability", ValueStatus: "NotVerified" }),
            "The local role result and RDP evidence remain independent of WinRM configuration");
        var denied = await new ApprovedWinRmCollector(baseline, now, clock, _ => throw new UnauthorizedAccessException(),
            _ => auth, _ => (true, true)).CollectAsync(default);
        check(denied.Observations.Any(r => r is { Entity: "winrm.listeners", Field: "sourceCoverage", Value: "NotAccessible" }) &&
            denied.Observations.Any(r => r is { Field: "configuredBasic", Value: false }), "Denied listener source preserves auth");
        var bounded = await new ApprovedWinRmCollector(baseline, now, clock,
            _ => Enumerable.Repeat(listener, ApprovedWinRmCollector.MaximumListeners + 1), _ => auth, _ => (true, true)).CollectAsync(default);
        check(bounded.Observations.Any(r => r is { Entity: "winrm.listeners", Field: "sourceCoverage", Value: "LimitExceeded" }) &&
            bounded.Observations.Count(r => r.Field == "configuredTransport") == ApprovedWinRmCollector.MaximumListeners,
            "Listener enumeration is bounded");
        clock.Utc = now.AddMinutes(2);
        int reads = 0;
        var expired = await new ApprovedWinRmCollector(baseline, now, clock, _ => { reads++; return [listener]; },
            _ => { reads++; return auth; }, _ => { reads++; return (true, true); }).CollectAsync(default);
        check(reads == 0 && expired.Observations.Count(r => r is { Field: "sourceCoverage", Value: "ApprovalExpired" }) == 3,
            "Expired approval prevents all three optional provider calls");
    }

    private sealed class WinRmFixtureClock(DateTimeOffset utc) : TimeProvider
    {
        public DateTimeOffset Utc { get; set; } = utc;
        public override DateTimeOffset GetUtcNow() => Utc;
    }

    private static void CheckSuppliedPolicyCorrelation(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), snapshot = Guid.NewGuid(), listener = Guid.NewGuid(), rule = Guid.NewGuid(), other = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 9, 20, 0, 0, TimeSpan.FromHours(3.5));
        var pair = new ApprovedListenerPolicyPair(listener, rule);
        var local = new SuppliedLocalListener(scope, snapshot, listener, now, SuppliedLocalListenerState.Observed);
        var policy = new SuppliedListenerPolicy(scope, snapshot, pair, now.AddMinutes(-2),
            SuppliedListenerAssociationState.Declared, SuppliedFirewallAction.Allow);
        Collection Project(SuppliedLocalListener[] observed, params SuppliedListenerPolicy[] declared) =>
            ApprovedLocalListenerPolicyReport.Project(scope, snapshot, now, [pair], observed, declared);
        Observation Get(Collection report, string field) => report.Observations.Single(row => row.Field == field);

        var valid = Project([local, local, local with { Scope = other }, local with { Snapshot = other }],
            policy, policy, policy with { Pair = new(listener, other) }, policy with { Pair = new(other, rule) });
        check(valid.Status == RunStatus.Success &&
            Get(valid, "localListenerEvidence") is { Value: "Observed", EvidenceType: "Observed" } &&
            Get(valid, "declaredFirewallAction") is { Value: "Allow", EvidenceType: "Configured" } &&
            Get(valid, "correlationStatus").Value is "DeclaredAssociationWithObservedLocalListener",
            "Correlation requires one exact approved pair in the same scope and snapshot; declarations remain configured evidence.");
        check(Get(Project([local with { State = SuppliedLocalListenerState.NotSeenInCompleteSnapshot }], policy),
                "correlationStatus").Value is "DeclaredAssociationWithoutListenerInCompleteSnapshot" &&
            Get(Project([local with { State = SuppliedLocalListenerState.AccessDenied }], policy),
                "correlationStatus").Value is "MissingComparableEvidence" &&
            Get(Project([local], policy with { Snapshot = other }), "declaredAssociationEvidence").Value is "NotCollected",
            "An absent listener in a complete snapshot differs from denied evidence and foreign policy.");
        var expired = Project([local], policy with { ObservedAt = now.AddMinutes(-11) });
        var conflict = Project([local, local with { State = SuppliedLocalListenerState.Unavailable }],
            policy with { State = SuppliedListenerAssociationState.AccessDenied });
        check(expired.Status == RunStatus.Partial && Get(expired, "correlationStatus").Value is "OutsideComparisonWindow" &&
            Get(conflict, "localListenerEvidence").Value is "Ambiguous" &&
            Get(conflict, "declaredAssociationEvidence").Value is "InvalidEvidence",
            "Stale and contradictory evidence never becomes a correlated observation.");
        check(ApprovedLocalListenerPolicyReport.Project(scope, snapshot, now, [pair, pair], [], []).Observations.Count == 0,
            "Duplicate pair approvals fail closed before projecting local observations.");

        var directory = Directory.CreateTempSubdirectory("emi-approved-listener-policy-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, valid.Status,
                [new(Guid.NewGuid(), new("27", "Remote access"), now, now, 0, valid)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("DeclaredAssociationWithObservedLocalListener", StringComparison.Ordinal) &&
                html.Contains("do not prove enforcement, remote reachability, or service identity", StringComparison.Ordinal) &&
                new[] {scope, snapshot, listener, rule, other}.All(identifier =>
                    !html.Contains(identifier.ToString("D"), StringComparison.OrdinalIgnoreCase) &&
                    !json.Contains(identifier.ToString("D"), StringComparison.OrdinalIgnoreCase)),
                "Standard reports preserve separate declarations and observations without exposing approval tokens.");
        }
        finally { directory.Delete(recursive: true); }
    }
}
