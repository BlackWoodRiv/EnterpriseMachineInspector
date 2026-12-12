using EMI.Application;
using EMI.Application.Analysis;
using System.Net;
using System.Net.NetworkInformation;
using EMI.Domain;
using EMI.Reporting;
using System.Text.Json;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;
using Adapter = EMI.Infrastructure.Windows.Collectors.WindowsNetworkCollector.AdapterProbe;
using Address = EMI.Infrastructure.Windows.Collectors.WindowsNetworkCollector.AddressEntry;

internal static class WindowsNetworkTests
{
    private static async Task CheckCurrentUserProxyAsync(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero);
        var baseline = new WindowsNetworkCollector(() => true, () => []);
        foreach (var (error, length, value, status, enabled) in new (int, uint, uint, string, bool?)[]
        {
            (0, 4, 0, "Present", false), (0, 4, 2, "Present", true), (2, 4, 0, "Missing", null),
            (5, 4, 0, "NotAccessible", null), (0, 2, 0, "Unresolved", null), (1630, 4, 0, "Unresolved", null)
        })
        {
            var collector = new ApprovedCurrentUserProxyCollector(baseline, now, new ProxyClock(now),
                () => ApprovedCurrentUserProxyCollector.Interpret(error, length, value));
            var result = await collector.CollectAsync(default);
            check(result.Observations.Any(o => o.Field == "manualProxyDeclaredEnabled" &&
                o.ValueStatus == status && object.Equals(o.Value, enabled)),
                "Current-user proxy declaration does not conflate zero with missing or inaccessible evidence");
        }
        int reads = 0;
        var expired = await new ApprovedCurrentUserProxyCollector(baseline, now.AddMinutes(-2),
            new ProxyClock(now), () => { reads++; return new("Present", true); }).CollectAsync(default);
        check(reads == 0 && expired.Observations.Any(o => o is { Field: "manualProxyDeclaredEnabled",
            Value: null, ValueStatus: "NotCollected" }), "Expired proxy scope does not query the registry");
    }

    private sealed class ProxyClock(DateTimeOffset at) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => at;
    }

    private static async Task CheckRemoteDesktopDeclarationsAsync(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero);
        var clock = new ProxyClock(now);
        var baseline = new ApprovedCurrentUserProxyCollector(new WindowsNetworkCollector(() => true, () => []),
            now, clock, () => new("Present", false));
        var configured = new ApprovedLocalRemoteDesktopPolicyCollector(baseline, now, clock,
            policy => ApprovedLocalRemoteDesktopPolicyCollector.Interpret(0, 4, policy ? 1u : 0u));
        var rows = (await configured.CollectAsync(default)).Observations;
        check(rows.Any(r => r is { Field: "manualProxyDeclaredEnabled", Value: false }) &&
            rows.Any(r => r is { Field: "policyAllowsRemoteDesktop", Value: false }) &&
            rows.Any(r => r is { Field: "localSettingAllowsRemoteDesktop", Value: true }) &&
            rows.Any(r => r is { Field: "declarationAgreement", Value: "Differs" }),
            "The local and policy declarations stay separate from each other and the proxy");
        var denied = new ApprovedLocalRemoteDesktopPolicyCollector(baseline, now, clock,
            policy => ApprovedLocalRemoteDesktopPolicyCollector.Interpret(policy ? 5 : 0, 4, 0));
        rows = (await denied.CollectAsync(default)).Observations;
        check(rows.Any(r => r is { Field: "policyAllowsRemoteDesktop", Value: null, ValueStatus: "NotAccessible" }) &&
            rows.Any(r => r is { Field: "localSettingAllowsRemoteDesktop", Value: true }) &&
            rows.Any(r => r is { Field: "declarationAgreement", Value: "NotComparable" }),
            "Inaccessible policy cannot hide the local declaration or imply either agreement or denial");
        check(ApprovedLocalRemoteDesktopPolicyCollector.Interpret(2, 4, 0) is { Status: "Missing", Allows: null } &&
            ApprovedLocalRemoteDesktopPolicyCollector.Interpret(0, 4, 2) is { Status: "Unresolved", Allows: null },
            "Missing and non-boolean remote desktop settings are not treated as disabled");
    }

    private static async Task CheckCurrentUserVpnProfilesAsync(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero);
        var clock = new ProxyClock(now);
        var baseline = new ApprovedLocalRemoteDesktopPolicyCollector(new WindowsNetworkCollector(() => true, () => []),
            now, clock, _ => new("Present", true));
        check(ApprovedCurrentUserVpnCollector.Parse("4096") is { Coverage: "Observed", Count: 4096 } &&
            ApprovedCurrentUserVpnCollector.Parse("4097") is { Coverage: "LimitExceeded", Count: null } &&
            ApprovedCurrentUserVpnCollector.Parse("0\nprivate") is { Coverage: "Unavailable", Count: null },
            "VPN scalar protocol refuses extra output and distinguishes the sampling ceiling");
        foreach (var (fixture, status, count) in new (string, string, int?)[]
        {
            ("0", "Present", 0), ("17", "Present", 17), ("AccessDenied", "NotAccessible", null),
            ("Unsupported", "NotSupported", null), ("Unavailable", "Unresolved", null)
        })
        {
            var collector = new ApprovedCurrentUserVpnCollector(baseline, now, clock, _ => Task.FromResult(fixture));
            var rows = (await collector.CollectAsync(default)).Observations;
            check(rows.Any(r => r.Field == "configuredVpnProfileCount" &&
                r.ValueStatus == status && object.Equals(r.Value, count)) &&
                rows.Any(r => r is { Field: "policyAllowsRemoteDesktop", Value: true }),
                "VPN coverage and zero are independent of Remote Desktop declarations");
        }
        int reads = 0;
        var expired = new ApprovedCurrentUserVpnCollector(baseline, now.AddMinutes(-2), clock, _ =>
        {
            reads++;
            return Task.FromResult("0");
        });
        var result = await expired.CollectAsync(default);
        check(reads == 0 && result.Observations.Any(r => r is { Field: "configuredVpnProfileCount",
            Value: null, ValueStatus: "NotCollected" }), "Expired VPN consent blocks the local query");
    }

    private static async Task CheckWindowsOwnerTablesAsync(Action<bool, string> check)
    {
        var table = new byte[4 + 3 * 24];
        table[0] = 3;
        table[4] = 2;  // TCP listener: ignore any peer bytes.
        table[4 + 12] = 192;
        table[4 + 20] = 1;
        table[28] = 5; // TCP established.
        table[28 + 4] = 127;
        table[28 + 12] = 127;
        table[28 + 20] = 1; // Same owner in two categories is one distinct owner.
        table[52] = 5;
        table[52 + 4] = 192;
        table[52 + 12] = 203;
        var tcp4 = ApprovedLocalEndpointTableCollector.Parse(ApprovedLocalEndpointTableCollector.Table.Tcp4, table, default);
        check(tcp4 is { Coverage: "Observed", Rows: 3, Wildcard: 1, Loopback: 1,
            OwnerPresent: 2, LoopbackPeer: 1, NonLoopbackPeer: 1, DistinctOwners: 1,
            WildcardOwners: 1, LoopbackOwners: 1, SpecificOwners: 0,
            LoopbackPeerOwners: 1, NonLoopbackPeerOwners: 0 },
            "IPv4 owner table exposes categories and coverage, not addresses or PID values");

        var tcp6 = new byte[4 + 56];
        tcp6[0] = 1;
        tcp6[4 + 15] = 1;
        tcp6[4 + 24 + 10] = tcp6[4 + 24 + 11] = 255;
        tcp6[4 + 24 + 12] = 127;
        tcp6[4 + 48] = 5;
        tcp6[4 + 52] = 3;
        var tcp6Result = ApprovedLocalEndpointTableCollector.Parse(ApprovedLocalEndpointTableCollector.Table.Tcp6, tcp6, default);
        check(tcp6Result is { Rows: 1, Loopback: 1, OwnerPresent: 1, LoopbackPeer: 1, NonLoopbackPeer: 0 },
            "IPv6 owner table keeps mapped IPv4 loopback distinct from non-loopback peers");

        var udp6 = new byte[4 + 28];
        udp6[0] = 1;
        udp6[4 + 24] = 4;
        var udp6Result = ApprovedLocalEndpointTableCollector.Parse(ApprovedLocalEndpointTableCollector.Table.Udp6, udp6, default);
        check(udp6Result is { Rows: 1, Wildcard: 1, OwnerPresent: 1, NonLoopbackPeer: 0 } &&
            ApprovedLocalEndpointTableCollector.Parse(ApprovedLocalEndpointTableCollector.Table.Udp4, new byte[4], default)
                is { Coverage: "Observed", Rows: 0 } &&
            ApprovedLocalEndpointTableCollector.Parse(ApprovedLocalEndpointTableCollector.Table.Udp4, new byte[] { 1, 0, 0, 0 }, default)
                is { Coverage: "InvalidTable" },
            "UDP has no peer attribution and corrupt or empty tables yield distinct coverage");
        var large = new byte[4 + (ApprovedLocalEndpointTableCollector.MaximumRowsPerTable + 1) * 12];
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(large, ApprovedLocalEndpointTableCollector.MaximumRowsPerTable + 1);
        check(ApprovedLocalEndpointTableCollector.Parse(ApprovedLocalEndpointTableCollector.Table.Udp4, large, default)
            is { Coverage: "BoundedSample", Rows: ApprovedLocalEndpointTableCollector.MaximumRowsPerTable },
            "Bounded local endpoint samples are not described as complete");

        var now = new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero);
        var baseline = new WindowsNetworkCollector(() => true, () => []);
        var collector = new ApprovedLocalEndpointTableCollector(baseline, now, new ProxyClock(now),
            (kind, _) => kind == ApprovedLocalEndpointTableCollector.Table.Tcp4 ? tcp4 : new("AccessDenied"));
        var result = await collector.CollectAsync(default);
        check(result.Observations.Any(o => o is { Entity: "network.localOwnerTable.Tcp4", Field: "ownerPidPresentCount", Value: 2 }) &&
            result.Observations.Any(o => o is { Entity: "network.localOwnerTable.Tcp4", Field: "distinctObservedOwnerCount", Value: 1 }) &&
            result.Observations.Any(o => o is { Entity: "network.localOwnerTable.Udp6", Field: "tableCoverage", Value: "AccessDenied" }) &&
            result.Observations.All(o => !(o.Entity.EndsWith(".Udp6", StringComparison.Ordinal) && o.Field == "observedRowCount")),
            "An inaccessible table does not hide a successful sibling or look like an observed zero");
    }

    internal static async Task RunAsync(Action<bool, string> check)
    {
        CheckApprovedNetworkContext(check);
        await CheckCurrentUserProxyAsync(check);
        await CheckRemoteDesktopDeclarationsAsync(check);
        await CheckCurrentUserVpnProfilesAsync(check);
        await CheckWindowsOwnerTablesAsync(check);
        await CheckScopedNetworkConfigurationAsync(check);
        await CheckScopedLocalEndpointAsync(check);
        CheckPassiveRouteCoverage(check);
        var adapter = new Adapter("fixture", "Test Adapter", NetworkInterfaceType.Ethernet, OperationalStatus.Up,
            1_000_000_000, () =>
            [
                new Address("unicast", IPAddress.Parse("192.0.2.10"), 24),
                new Address("unicast", IPAddress.Parse("fe80::1%12"), 64),
                new Address("gateway", IPAddress.Parse("192.0.2.1")),
                new Address("dns", IPAddress.Parse("192.0.2.53"))
            ], () => new WindowsNetworkCollector.Ipv4Settings(12, 1500, false),
            () => new WindowsNetworkCollector.Ipv6Settings(15, 1280));
        var inaccessible = adapter with { Id = "denied", Speed = -1,
            ReadAddresses = () => throw new NetworkInformationException(), ReadIpv4 = () => null, ReadIpv6 = () => throw new UnauthorizedAccessException() };
        var collector = new WindowsNetworkCollector(() => true, () => [inaccessible, adapter]);
        var result = await collector.CollectAsync(default);
        Observation Find(string entity, string field) =>
            result.Observations.Single(item => item.Entity == entity && item.Field == field);

        check(result.Status == RunStatus.Partial && Find("adapter:fixture", "operationalStatus").Value is "Up" &&
            Find("adapter:fixture", "linkSpeed") is { Value: 1_000_000_000L, Unit: "bits/second" },
            "Local link status and link-speed units remain explicit");
        check(Find("adapter:fixture/unicast/192.0.2.10", "prefixLength").Value is 24 &&
            Find("adapter:fixture/unicast/fe80::1%12", "addressFamily").Value is "InterNetworkV6" &&
            Find("adapter:fixture/unicast/fe80::1%12", "prefixLength").Value is 64,
            "IPv4 and scoped IPv6 addresses preserve their prefixes and families");
        check(Find("adapter:fixture/gateway/192.0.2.1", "address").Value is "192.0.2.1" &&
            Find("adapter:fixture/dns/192.0.2.53", "address").Value is "192.0.2.53",
            "Gateway and DNS metadata retain distinct roles");
        check(Find("adapter:denied", "ipConfiguration").ValueStatus == "NotAccessible" &&
            Find("adapter:denied", "linkSpeed").ValueStatus == "Unresolved",
            "An adapter IP-read failure does not hide its identity or independent adapters");

        check(result.Observations.All(item => item.Classification == DataClassification.Restricted),
            "Network topology and adapter observations are marked Restricted");

        check(Find("adapter:fixture", "ipv4InterfaceIndex").Value is 12 &&
            Find("adapter:fixture", "ipv4Mtu") is { Value: 1500, Unit: "bytes" } &&
            Find("adapter:fixture", "ipv4DhcpEnabled") is { Value: false, ValueStatus: "Present" } &&
            Find("adapter:denied", "ipv4DhcpEnabled") is { Value: null, ValueStatus: "NotApplicable" },
            "IPv4 index, MTU and DHCP use explicit values or an inapplicable status");

        check(Find("adapter:fixture", "ipv6InterfaceIndex").Value is 15 &&
            Find("adapter:fixture", "ipv6Mtu") is { Value: 1280, Unit: "bytes", Classification: DataClassification.Restricted } &&
            Find("adapter:denied", "ipv6InterfaceProperties").ValueStatus == "NotAccessible",
            "IPv6 link properties are independent of IPv4 and retain their classification");

        var many = new WindowsNetworkCollector(() => true, () =>
        [
            adapter with
            {
                ReadIpv6 = () => null,
                ReadAddresses = () => Enumerable.Range(0, WindowsNetworkCollector.MaximumAddressesPerAdapter + 1)
                    .Select(index => new Address("unicast", new IPAddress(new byte[] { 192, 0, (byte)(index / 256), (byte)index }), 24))
            }
        ]);
        var capped = await many.CollectAsync(default);
        check(capped.ErrorCode == "NetworkInventoryLimit" &&
            capped.Observations.Count(item => item.Field == "address") == WindowsNetworkCollector.MaximumAddressesPerAdapter,
            "Address budget truncates output and records the limit");

        check(capped.Observations.Single(item => item.Field == "ipv6Mtu") is { Value: null, ValueStatus: "NotApplicable" },
            "An interface without IPv6 properties does not report a zero MTU");

        var prefixCases = await new WindowsNetworkCollector(() => true, () =>
        [
            adapter with
            {
                ReadAddresses = () =>
                [
                    new Address("unicast", IPAddress.Parse("192.0.2.10"), 0),
                    new Address("unicast", IPAddress.Parse("192.0.2.11"), 33),
                    new Address("unicast", IPAddress.Parse("2001:db8::1"), 128),
                    new Address("unicast", IPAddress.Parse("2001:db8::2"), null),
                    new Address("gateway", IPAddress.Parse("192.0.2.1"), 24)
                ]
            },
            inaccessible
        ]).CollectAsync(default);
        Observation Prefix(string field) => prefixCases.Observations.Single(item => item.Entity == "network:coverage" && item.Field == field);
        check(Prefix("sampledIpv4UnicastAddresses").Value is 2 && Prefix("sampledIpv6UnicastAddresses").Value is 2 &&
            Prefix("sampledIpv4UnicastWithKnownPrefix") is { Value: 1, Classification: DataClassification.Restricted } &&
            Prefix("sampledIpv6UnicastWithKnownPrefix") is { Value: 1, Unit: "count" },
            "Prefix counts separate families, include zero and maximum lengths, and exclude invalid, absent and non-unicast entries");
        check(capped.Observations.Single(item => item.Field == "sampledIpv4UnicastWithKnownPrefix").Value
            is WindowsNetworkCollector.MaximumAddressesPerAdapter,
            "The prefix summary covers the same bounded address sample as the emitted rows");

        foreach (bool hasIpv6Unicast in new[] { false, true })
        {
            var ipv6Coverage = await new WindowsNetworkCollector(() => true, () =>
            [
                adapter with
                {
                    ReadAddresses = () => hasIpv6Unicast
                        ? [new Address("unicast", IPAddress.Parse("2001:db8::5"), -1)]
                        : [new Address("dns", IPAddress.Parse("2001:db8::53"))]
                }
            ]).CollectAsync(default);
            Observation ReadPrefixCoverage(string field) =>
                ipv6Coverage.Observations.Single(item => item.Entity == "network:coverage" && item.Field == field);
            int expected = hasIpv6Unicast ? 1 : 0;
            check(Equals(ReadPrefixCoverage("sampledIpv6UnicastAddresses").Value, expected) &&
                ReadPrefixCoverage("sampledIpv6UnicastWithKnownPrefix").Value is 0 &&
                Equals(ReadPrefixCoverage("adaptersWithObservedIpv6Unicast").Value, expected),
                "A sampled IPv6 unicast with unknown prefix is not equivalent to observing no IPv6 unicast");
        }

        var stateCases = new WindowsNetworkCollector(() => true, () =>
        [
            adapter with { Id = "missing-link", Status = OperationalStatus.NotPresent },
            adapter with { Id = "down-link", Status = OperationalStatus.Down },
            adapter with { Id = "unknown-link", Status = OperationalStatus.Unknown },
            adapter with { Id = "future-link", Status = (OperationalStatus)12345 }
        ]);
        var observedStates = (await stateCases.CollectAsync(default)).Observations
            .Where(item => item.Field == "operationalStatus").ToDictionary(item => item.Entity);
        check(observedStates["adapter:missing-link"] is { Value: "NotPresent", ValueStatus: "Present" } &&
            observedStates["adapter:down-link"] is { Value: "Down", ValueStatus: "Present" } &&
            new[] { "adapter:unknown-link", "adapter:future-link" }.All(key => observedStates[key] is
                { Value: null, ValueStatus: "Unresolved", Source: "NetworkInterface.OperationalStatus",
                    EvidenceType: "Observed", Classification: DataClassification.Restricted }),
            "The local adapter reports known states while unknown or future codes stay unresolved");

        var zeroAndDenied = await new WindowsNetworkCollector(() => true, () =>
        [
            adapter with { Id = "reported-zero", Speed = 0 },
            adapter with { Id = "speed-denied", ReadSpeed = () => throw new NetworkInformationException() },
            adapter with { Id = "reported-speed", Speed = 0, ReadSpeed = () => 10_000_000_000L }
        ]).CollectAsync(default);
        Observation Speed(string id) => zeroAndDenied.Observations.Single(item =>
            item.Entity == $"adapter:{id}" && item.Field == "linkSpeed");
        check(Speed("reported-zero") is { Value: null, ValueStatus: "Unresolved", Unit: "bits/second" } &&
            Speed("speed-denied") is { Value: null, ValueStatus: "NotAccessible" } &&
            Speed("reported-speed") is { Value: 10_000_000_000L, ValueStatus: "Present",
                Source: "NetworkInterface.Speed", Unit: "bits/second" } &&
            zeroAndDenied.Observations.Any(item => item.Entity == "adapter:speed-denied" &&
                item.Field == "operationalStatus" && item.Value is "Up"),
            "Zero, denied, and positive reported link speeds stay distinct without losing independent state");

        Observation Coverage(string field) => Find("network:coverage", field);
        check(Coverage("sampledAdapters") is { Value: 2, Unit: "count", EvidenceType: "Inferred" } &&
            Coverage("observedStateUp").Value is 2 && Coverage("adaptersWithUnresolvedState").Value is 0 &&
            Coverage("adaptersWithObservedIpv4Unicast").Value is 1 &&
            Coverage("adaptersWithObservedIpv6Unicast").Value is 1 &&
            Coverage("adaptersWithIncompleteAddressing").Value is 1,
            "Aggregate counts retain both local address families without conflating denied coverage with absence");
        check(capped.Observations.Single(item => item.Field == "adaptersWithIncompleteAddressing").Value is 1 &&
            capped.Observations.Single(item => item.Field == "adaptersWithObservedIpv4Unicast").Value is 1 &&
            capped.ErrorCode == "NetworkInventoryLimit",
            "A truncated address sample counts actually observed families but keeps incomplete coverage explicit");
        var mtuCases = await new WindowsNetworkCollector(() => true, () =>
        [
            adapter,
            inaccessible,
            adapter with
            {
                Id = "malformed-mtu", ReadIpv4 = () => new WindowsNetworkCollector.Ipv4Settings(12, 0, true),
                ReadIpv6 = () => new WindowsNetworkCollector.Ipv6Settings(15, -1)
            },
            adapter with
            {
                Id = "denied-ipv4", ReadIpv4 = () => throw new UnauthorizedAccessException(), ReadIpv6 = () => null
            }
        ]).CollectAsync(default);
        Observation MtuSummary(string field) => mtuCases.Observations.Single(item =>
            item.Entity == "network:coverage" && item.Field == field);
        check(new[] { "ipv4", "ipv6" }.All(family =>
            new[] { "Present", "NotApplicable", "NotAccessible", "Unresolved" }.All(status =>
                MtuSummary(family + "Mtu" + status) is
                    { Value: 1, Classification: DataClassification.Restricted, EvidenceType: "Inferred", Unit: "count" })),
            "Each local address family independently counts supported, denied, absent, and malformed MTU evidence");
        check(mtuCases.Observations.Where(item => item.Entity == "adapter:malformed-mtu" &&
                item.Field is "ipv4Mtu" or "ipv6Mtu").All(item => item.Value is null && item.ValueStatus == "Unresolved") &&
            mtuCases.Observations.Any(item => item.Entity == "adapter:malformed-mtu" &&
                item.Field == "ipv4DhcpEnabled" && item.Value is true),
            "An unusable MTU does not invalidate independently observed interface settings");

        var dhcpCases = await new WindowsNetworkCollector(() => true, () =>
        [
            adapter,
            inaccessible,
            adapter with
            {
                Id = "dhcp-on", ReadAddresses = () => throw new UnauthorizedAccessException(),
                ReadIpv4 = () => new WindowsNetworkCollector.Ipv4Settings(12, 0, true)
            },
            adapter with { Id = "dhcp-unknown", ReadIpv4 = () => throw new UnauthorizedAccessException() }
        ]).CollectAsync(default);
        check(new[] { "Enabled", "Disabled", "NotApplicable", "Unavailable" }.All(bucket =>
            dhcpCases.Observations.Single(item => item.Entity == "network:coverage" &&
                item.Field == "ipv4Dhcp" + bucket + "Adapters") is
                { Value: 1, Classification: DataClassification.Restricted, EvidenceType: "Inferred", Unit: "count" }),
            "The local DHCP summary counts independently of usable MTU and accessible IP-address information");
        check(dhcpCases.Observations.Single(item => item.Entity == "adapter:dhcp-on" &&
                item.Field == "ipv4DhcpEnabled") is { Value: true, ValueStatus: "Present" } &&
            dhcpCases.Observations.Single(item => item.Entity == "adapter:dhcp-unknown" &&
                item.Field == "ipv4InterfaceProperties").ValueStatus == "NotAccessible",
            "A denial is distinct from valid false DHCP evidence");

        var unsupported = new WindowsNetworkCollector(() => false, () => throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "06") is WindowsNetworkCollector,
            "Independent network collector is registered and platform-guarded");
    }
    private static void CheckPassiveRouteCoverage(Action<bool, string> check)
    {
        var a = Guid.Parse("247a0feb-42f3-4848-bccf-92397390d34b");
        var b = Guid.Parse("956e3194-b535-4029-a724-d5d37b049f6c");
        var c = Guid.Parse("0a700256-0a47-4a2d-85c1-a00bd023401a");
        const PassiveRouteScope complete = PassiveRouteScope.ObservedComplete;
        const PassiveRouteFamily ipv4 = PassiveRouteFamily.Ipv4;
        const PassiveRouteFamily ipv6 = PassiveRouteFamily.Ipv6;
        var default4 = new PassiveRouteRow(a, ipv4, 0, ReportedMetric: 0);
        var rows = PassiveRouteCoverage.Summarize(complete, [default4, default4,
            new(b, ipv6, 0), new(c, ipv6, 128, 40)]);
        check(rows.Scope == complete && rows.AmbiguousIdentities == 0 &&
            rows.Families.SequenceEqual([new(ipv4, 1, 1, 0, 0), new(ipv6, 2, 1, 1, 1)]),
            "Exact duplicates, default prefixes, families and known zero metrics are distinct");

        var conflict = PassiveRouteCoverage.Summarize(complete, [default4, default4 with { ReportedMetric = 10 },
            new(c, ipv6, 128)]);
        check(conflict.Scope == PassiveRouteScope.ObservedPartial && conflict.AmbiguousIdentities == 1 &&
            conflict.Families[0].Rows == 0 && conflict.Families[1].Rows == 1,
            "Contradictory passive identities downgrade coverage rather than publish an arbitrary route");
        check(PassiveRouteCoverage.Summarize(PassiveRouteScope.AccessDenied, []).Families.Count == 0 &&
            PassiveRouteCoverage.Summarize(complete, []).Families.All(group => group.Rows == 0),
            "Denied route evidence does not become a complete observed zero");
        bool rejected = false;
        try { _ = PassiveRouteCoverage.Summarize(complete, [default4 with { PrefixLength = 33 }]); }
        catch (ArgumentException) { rejected = true; }
        check(rejected, "Out-of-family prefix lengths are rejected without inspecting any address");
    }

    private static async Task CheckScopedNetworkConfigurationAsync(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), snapshot = Guid.NewGuid(), foreign = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.Zero);
        const ApprovedNetworkConfigurationSource proxy = ApprovedNetworkConfigurationSource.Proxy;
        const ApprovedNetworkConfigurationSource vpn = ApprovedNetworkConfigurationSource.VpnProfile;
        const ApprovedNetworkConfigurationSource remote = ApprovedNetworkConfigurationSource.RemoteAccessPolicy;
        var approval = new ApprovedNetworkConfigurationScope(scope, snapshot, now.AddMinutes(-1), now.AddMinutes(1),
            proxy | vpn | remote);
        var clock = new NetworkConfigurationFixtureClock(now);
        var proxyClaim = new SuppliedNetworkConfigurationClaim(scope, snapshot, proxy, now,
            NetworkConfigurationCoverage.Observed, SuppliedNetworkDeclaration.Declared);
        var vpnClaim = new SuppliedNetworkConfigurationClaim(scope, snapshot, vpn, now, NetworkConfigurationCoverage.AccessDenied);
        var remoteClaim = new SuppliedNetworkConfigurationClaim(scope, snapshot, remote, now, NetworkConfigurationCoverage.Unsupported);
        var input = new SuppliedNetworkConfigurationInputs(proxyClaim, vpnClaim, remoteClaim);
        int reads = 0;
        ValueTask<SuppliedNetworkConfigurationInputs> Supply(ApprovedNetworkConfigurationScope _, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            reads++;
            return ValueTask.FromResult(input);
        }
        check((await new ScopedNetworkConfigurationCollector(approval with { Sources = ApprovedNetworkConfigurationSource.None },
            Supply, clock).CollectAsync(default)).Status == RunStatus.Skipped && reads == 0,
            "An absent configuration approval cannot invoke the supplied provider.");
        var selected = await new ScopedNetworkConfigurationCollector(approval with { Sources = proxy }, Supply, clock)
            .CollectAsync(default);
        check(selected.Observations is [{ Entity: "network.approvedConfiguration.Proxy", Value: "Declared" }],
            "Evidence cannot expand approved network configuration categories.");

        var collector = new ScopedNetworkConfigurationCollector(approval, Supply, clock);
        var scan = await new Scanner(new CollectorRegistry([collector]), clock)
            .ScanAsync("fixture-machine", "custom", [collector.Descriptor], default);
        static Observation Row(Collection report, ApprovedNetworkConfigurationSource source) =>
            report.Observations.Single(item => item.Entity == "network.approvedConfiguration." + source);
        var report = scan.Runs.Single().Result;
        check(Row(report, proxy) is { Value: "Declared", ValueStatus: "Present" } &&
              Row(report, vpn) is { Value: null, ValueStatus: "NotAccessible" } &&
              Row(report, remote) is { Value: null, ValueStatus: "NotSupported" },
            "A declared proxy, denied VPN and unsupported remote access evidence remain independent.");
        input = new(proxyClaim with { Snapshot = foreign }, vpnClaim with
            { Coverage = NetworkConfigurationCoverage.Observed, Declaration = SuppliedNetworkDeclaration.NotDeclared },
            remoteClaim with { Declaration = SuppliedNetworkDeclaration.ExplicitlyDisabled });
        var partial = await collector.CollectAsync(default);
        check(Row(partial, proxy) is { Value: null, ValueStatus: "ScopeMismatch" } &&
              Row(partial, remote) is { Value: null, ValueStatus: "InvalidEvidence" } &&
              Row(partial, vpn) is { Value: "NotDeclared", ValueStatus: "Present" },
            "Foreign or contradictory evidence cannot erase a separate explicit declaration outcome.");

        var folder = Directory.CreateTempSubdirectory("emi-approved-network-configuration-");
        try
        {
            ReportWriter.Write(scan, folder);
            var bundle = ReportValidator.LoadSnapshot(folder);
            string html = File.ReadAllText(Path.Combine(folder.FullName, "index.html"));
            string json = File.ReadAllText(Path.Combine(folder.FullName, "summary.json"));
            check(bundle is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                  html.Contains("network.approvedConfiguration.Proxy", StringComparison.Ordinal) &&
                  json.Contains("NotAccessible", StringComparison.Ordinal) &&
                  new[] {scope, snapshot, foreign}.All(id => !html.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase) &&
                      !json.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase)),
                "Standard restricted HTML/JSON retain categories and statuses without exporting scope identifiers.");
        }
        finally { folder.Delete(recursive: true); }
    }

    private static async Task CheckScopedLocalEndpointAsync(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), snapshot = Guid.NewGuid(), ownerDenied = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.Zero);
        const ApprovedLocalEndpointProtocol tcp = ApprovedLocalEndpointProtocol.Tcp;
        const ApprovedLocalEndpointProtocol udp = ApprovedLocalEndpointProtocol.Udp;
        var approval = new ApprovedLocalEndpointScope(scope, snapshot, now.AddMinutes(-1), now.AddMinutes(1), tcp | udp);
        var clock = new NetworkConfigurationFixtureClock(now);
        var wildcard = new SuppliedLocalEndpoint(ownerDenied, LocalEndpointBinding.Wildcard, LocalEndpointOwnerCoverage.AccessDenied);
        var loopback = new SuppliedLocalEndpoint(Guid.NewGuid(), LocalEndpointBinding.Loopback, LocalEndpointOwnerCoverage.Observed);
        var tcpTable = new SuppliedLocalEndpointTable(scope, snapshot, tcp, now, LocalEndpointTableCoverage.Partial,
            [wildcard, loopback, wildcard]);
        var udpTable = new SuppliedLocalEndpointTable(scope, snapshot, udp, now, LocalEndpointTableCoverage.Complete, []);
        var input = new SuppliedLocalEndpointInputs(tcpTable, udpTable);
        ScopedLocalEndpointCollector Create(ApprovedLocalEndpointScope selected) =>
            new(selected, (_, _) => ValueTask.FromResult(input), clock);
        var collector = Create(approval);
        var scan = await new Scanner(new CollectorRegistry([collector]), clock)
            .ScanAsync("fixture-machine", "custom", [collector.Descriptor], default);
        var report = scan.Runs.Single().Result;
        static object? Value(Collection data, ApprovedLocalEndpointProtocol protocol, string field) =>
            data.Observations.Single(row => row.Entity == "network.approvedEndpoints." + protocol && row.Field == field).Value;
        check(Value(report, tcp, "observedEndpointCount") is 2 && Value(report, tcp, "wildcardBindingCount") is 1 &&
              Value(report, tcp, "loopbackBindingCount") is 1 && Value(report, tcp, "ownerDeniedCount") is 1 &&
              Value(report, udp, "observedEndpointCount") is 0,
            "TCP and UDP counts retain binding, ownership and protocol distinctions with duplicate rows removed.");
        input = new(tcpTable with { Rows = [wildcard, wildcard with { Binding = LocalEndpointBinding.SpecificLocal }] },
            udpTable with { Coverage = LocalEndpointTableCoverage.AccessDenied });
        var rejected = await collector.CollectAsync(default);
        check(rejected.Observations.Count == 2 && Value(rejected, tcp, "endpointTableCoverage") is "InvalidEvidence" &&
              Value(rejected, udp, "endpointTableCoverage") is "AccessDenied",
            "A conflicting source or denied table contributes coverage only, with no fabricated count.");
        input = new(tcpTable with { Snapshot = Guid.NewGuid() }, udpTable);
        var foreign = await collector.CollectAsync(default);
        check(Value(foreign, tcp, "endpointTableCoverage") is "ScopeMismatch" &&
              Value(foreign, udp, "observedEndpointCount") is 0 &&
              (await Create(approval with { Protocols = udp }).CollectAsync(default)).Observations.All(row =>
                  row.Entity == "network.approvedEndpoints.Udp"),
            "Foreign or unapproved TCP evidence cannot alter the independent approved UDP result.");

        var folder = Directory.CreateTempSubdirectory("emi-approved-local-endpoint-fixture-");
        try
        {
            ReportWriter.Write(scan, folder);
            var bundle = ReportValidator.LoadSnapshot(folder);
            string html = File.ReadAllText(Path.Combine(folder.FullName, "index.html"));
            string json = File.ReadAllText(Path.Combine(folder.FullName, "summary.json"));
            check(bundle is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                  html.Contains("wildcardBindingCount", StringComparison.Ordinal) &&
                  json.Contains("ownerDeniedCount", StringComparison.Ordinal) &&
                  new[] {scope, snapshot, ownerDenied, loopback.Reference}.All(id =>
                      !html.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase) &&
                      !json.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase)),
                "Standard restricted HTML/JSON exposes aggregate local evidence without exporting endpoint references.");
        }
        finally { folder.Delete(recursive: true); }
    }

    private sealed class NetworkConfigurationFixtureClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private static void CheckApprovedNetworkContext(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), snapshot = Guid.NewGuid(), adapter = Guid.NewGuid(), neighbor = Guid.NewGuid(), route = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 9, 20, 0, 0, TimeSpan.FromHours(3.5));
        const SuppliedNetworkContextCoverage complete = SuppliedNetworkContextCoverage.Complete;
        var link = new SuppliedNetworkContext(scope, snapshot, adapter, SuppliedNetworkContextSource.InterfaceIdentity,
            now, complete, Link: SuppliedLinkCategory.Virtual);
        var protocol4 = link with { Source = SuppliedNetworkContextSource.Ipv4Protocol, Link = null, Protocol = SuppliedProtocolMode.Dhcp };
        var protocol6 = protocol4 with { Source = SuppliedNetworkContextSource.Ipv6Protocol, Protocol = SuppliedProtocolMode.RouterAdvertised };
        var routes4 = protocol4 with { Source = SuppliedNetworkContextSource.Ipv4Routes, Protocol = null,
            Routes = [new(route, PassiveRouteFamily.Ipv4, 0, 20)] };
        var routes6 = routes4 with { Source = SuppliedNetworkContextSource.Ipv6Routes, Routes = [] };
        var cache4 = routes4 with { Source = SuppliedNetworkContextSource.Ipv4Neighbors, Routes = null, Neighbors = new(2, 1) };
        var cache6 = cache4 with { Source = SuppliedNetworkContextSource.Ipv6Neighbors, Neighbors = new(0, 0) };
        Collection Project(params SuppliedNetworkContext[] supplied) =>
            ApprovedNetworkContextReport.Project(scope, snapshot, now, [adapter], supplied);
        Observation Find(Collection report, SuppliedNetworkContextSource source, string field) =>
            report.Observations.Single(item => item.Entity.EndsWith("." + source, StringComparison.Ordinal) && item.Field == field);

        var valid = Project(link, protocol4, protocol6, routes4, routes6, cache4, cache6,
            cache4 with { Snapshot = neighbor }, protocol4 with { Scope = neighbor }, link with { InterfaceReference = neighbor });
        check(valid.Status == RunStatus.Success && Find(valid, link.Source, "linkCategory").Value is "Virtual" &&
            Find(valid, protocol4.Source, "suppliedProtocolMode").Value is "Dhcp" &&
            Find(valid, protocol6.Source, "suppliedProtocolMode").Value is "RouterAdvertised" &&
            Find(valid, routes4.Source, "defaultPrefixCount").Value is 1 &&
            Find(valid, routes6.Source, "boundedRouteCount").Value is 0 &&
            Find(valid, cache4.Source, "unresolvedNeighborCacheCount").Value is 1 &&
            valid.Observations.All(item => item.ObservedAtUtc.Offset == TimeSpan.Zero),
            "Approved local adapter categories and per-family metadata remain independent in the exact supplied snapshot.");
        var limited = Project(routes4, cache4 with { Coverage = SuppliedNetworkContextCoverage.AccessDenied, Neighbors = null });
        check(limited.Status == RunStatus.Partial && Find(limited, routes4.Source, "boundedRouteCount").Value is 1 &&
            Find(limited, cache4.Source, "sourceCoverage").Value is "AccessDenied" &&
            Find(limited, cache6.Source, "sourceCoverage").Value is "NotCollected" &&
            !limited.Observations.Any(item => item.Field == "boundedNeighborCacheCount"),
            "A denied cache cannot be inferred from route evidence or reported as an observed zero.");
        var conflict = Project(link, link with { Link = SuppliedLinkCategory.Physical },
            routes4 with { Routes = [new(route, PassiveRouteFamily.Ipv6, 64)] },
            routes6 with { Routes = [new(route, PassiveRouteFamily.Ipv6, 64), new(route, PassiveRouteFamily.Ipv6, 128)] },
            cache4 with { Neighbors = new(0, 1) });
        check(conflict.Status == RunStatus.Partial &&
            Find(conflict, link.Source, "sourceCoverage").Value is "Ambiguous" &&
            Find(conflict, routes4.Source, "sourceCoverage").Value is "InvalidEvidence" &&
            Find(conflict, routes6.Source, "sourceCoverage").Value is "Partial" &&
            Find(conflict, cache4.Source, "sourceCoverage").Value is "InvalidEvidence",
            "Contradictory claims and invalid family/count combinations cannot produce full source coverage.");
        check(ApprovedNetworkContextReport.Project(scope, snapshot, now, [adapter, adapter], []).Observations.Count == 0,
            "Duplicate approvals fail closed before projecting adapter categories.");

        var directory = Directory.CreateTempSubdirectory("emi-approved-network-context-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, valid.Status,
                [new(Guid.NewGuid(), new("06", "Network"), now, now, 0, valid)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("unresolvedNeighborCacheCount", StringComparison.Ordinal) &&
                html.Contains("not proof of connectivity, reachability, or policy", StringComparison.Ordinal) &&
                new[] {scope, snapshot, adapter, neighbor, route}.All(id =>
                    !html.Contains(id.ToString("D"), StringComparison.OrdinalIgnoreCase) &&
                    !json.Contains(id.ToString("D"), StringComparison.OrdinalIgnoreCase)),
                "Standard reports preserve normalized route and cache coverage without exposing opaque input tokens.");
        }
        finally { directory.Delete(recursive: true); }
    }

}
