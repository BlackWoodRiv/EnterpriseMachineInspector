using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed class WindowsNetworkCollector : ICollector
{
    internal const int MaximumAdapters = 256;
    internal const int MaximumAddressesPerAdapter = 256;
    private const string InterfaceSource = "NetworkInterface.GetAllNetworkInterfaces";
    private const string AddressSource = "NetworkInterface.GetIPProperties";

    private readonly Func<bool> isSupported;
    private readonly Func<IEnumerable<AdapterProbe>> enumerate;

    public WindowsNetworkCollector() : this(OperatingSystem.IsWindows, ReadLocalAdapters)
    {
    }

    internal WindowsNetworkCollector(Func<bool> isSupported, Func<IEnumerable<AdapterProbe>> enumerate)
    {
        this.isSupported = isSupported;
        this.enumerate = enumerate;
    }

    public CollectorDescriptor Descriptor { get; } = new("06", "Network infrastructure");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!isSupported())
            return Task.FromResult(new Collection(RunStatus.NotSupported, "Live collection requires Windows.", []));

        var observations = new List<Observation>();
        var adapters = enumerate().Take(MaximumAdapters + 1).ToArray();
        bool truncated = adapters.Length > MaximumAdapters;
        int sampledAdapters = Math.Min(adapters.Length, MaximumAdapters);
        int ipv4Observed = 0, ipv6Observed = 0, addressingIncomplete = 0, unresolvedStates = 0;
        int ipv4UnicastSampled = 0, ipv6UnicastSampled = 0, ipv4PrefixesKnown = 0, ipv6PrefixesKnown = 0;
        var states = new SortedDictionary<string, int>(StringComparer.Ordinal);
        const string ipv4Source = "IPInterfaceProperties.GetIPv4Properties";
        const string ipv6Source = "IPInterfaceProperties.GetIPv6Properties";
        var mtuCoverage = new Dictionary<(string Family, string Status), int>();
        int dhcpEnabled = 0, dhcpDisabled = 0, dhcpNotApplicable = 0, dhcpUnavailable = 0;
        foreach (var adapter in adapters.Take(MaximumAdapters))
        {
            cancellationToken.ThrowIfCancellationRequested();
            string entity = "adapter:" + adapter.Id;
            var observedAt = DateTimeOffset.UtcNow;
            Add(entity, "name", adapter.Name, InterfaceSource);
            Add(entity, "interfaceType", adapter.Type.ToString(), InterfaceSource);
            // The local link's observed state is not evidence that an endpoint is reachable.
            string? observedStatus = adapter.Status switch
            {
                OperationalStatus.Up or OperationalStatus.Down or OperationalStatus.Testing or
                OperationalStatus.Dormant or OperationalStatus.NotPresent or OperationalStatus.LowerLayerDown
                    => adapter.Status.ToString(),
                _ => null
            };
            Add(entity, "operationalStatus", observedStatus, "NetworkInterface.OperationalStatus",
                valueStatus: observedStatus is null ? "Unresolved" : "Present");
            if (observedStatus is null)
                unresolvedStates++;
            else
                states[observedStatus] = states.GetValueOrDefault(observedStatus) + 1;
            // This speed is reported by the interface provider, not sampled throughput.
            try
            {
                long linkSpeed = adapter.ReadSpeed?.Invoke() ?? adapter.Speed;
                Add(entity, "linkSpeed", linkSpeed > 0 ? linkSpeed : null,
                    "NetworkInterface.Speed", "bits/second", linkSpeed > 0 ? "Present" : "Unresolved");
            }
            catch (Exception ex) when (ex is NetworkInformationException or UnauthorizedAccessException)
            {
                Add(entity, "linkSpeed", null, "NetworkInterface.Speed", "bits/second", "NotAccessible");
            }

            try
            {
                var addresses = adapter.ReadAddresses().Take(MaximumAddressesPerAdapter + 1).ToArray();
                bool addressLimit = addresses.Length > MaximumAddressesPerAdapter;
                truncated |= addressLimit;
                if (addressLimit)
                    addressingIncomplete++;
                bool sawIpv4 = false, sawIpv6 = false;
                Add(entity, "addressLimitReached", addressLimit, AddressSource);
                foreach (var entry in addresses.Take(MaximumAddressesPerAdapter))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (entry.Role == "unicast")
                    {
                        sawIpv4 |= entry.Address.AddressFamily == AddressFamily.InterNetwork;
                        sawIpv6 |= entry.Address.AddressFamily == AddressFamily.InterNetworkV6;
                        if (entry.Address.AddressFamily == AddressFamily.InterNetwork)
                        {
                            ipv4UnicastSampled++;
                            if (entry.PrefixLength is >= 0 and <= 32) ipv4PrefixesKnown++;
                        }
                        else if (entry.Address.AddressFamily == AddressFamily.InterNetworkV6)
                        {
                            ipv6UnicastSampled++;
                            if (entry.PrefixLength is >= 0 and <= 128) ipv6PrefixesKnown++;
                        }
                    }
                    string address = entry.Address.ToString();
                    string addressEntity = $"{entity}/{entry.Role}/{address}";
                    Add(addressEntity, "address", address, AddressSource);
                    Add(addressEntity, "addressFamily", entry.Address.AddressFamily.ToString(), AddressSource);
                    if (entry.PrefixLength is int prefix)
                        Add(addressEntity, "prefixLength", prefix, AddressSource, "bits");
                }
                if (sawIpv4) ipv4Observed++;
                if (sawIpv6) ipv6Observed++;
            }
            catch (Exception ex) when (ex is NetworkInformationException or UnauthorizedAccessException)
            {
                addressingIncomplete++;
                Add(entity, "ipConfiguration", null, AddressSource, valueStatus: "NotAccessible");
            }

            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                var ipv4 = adapter.ReadIpv4();
                string status = ipv4 is null ? "NotApplicable" : "Present";
                Add(entity, "ipv4InterfaceIndex", ipv4?.Index, ipv4Source, valueStatus: status);
                string mtuStatus = ipv4 is null ? "NotApplicable" : ipv4.Mtu > 0 ? "Present" : "Unresolved";
                Add(entity, "ipv4Mtu", mtuStatus == "Present" ? ipv4?.Mtu : null, ipv4Source, "bytes", mtuStatus);
                CountMtu("ipv4", mtuStatus);
                Add(entity, "ipv4DhcpEnabled", ipv4?.DhcpEnabled, ipv4Source, valueStatus: status);
                if (ipv4 is null) dhcpNotApplicable++;
                else if (ipv4.DhcpEnabled) dhcpEnabled++;
                else dhcpDisabled++;
            }
            catch (Exception ex) when (ex is NetworkInformationException or UnauthorizedAccessException)
            {
                Add(entity, "ipv4InterfaceProperties", null, ipv4Source, valueStatus: "NotAccessible");
                CountMtu("ipv4", "NotAccessible");
                dhcpUnavailable++;
            }

            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                var ipv6 = adapter.ReadIpv6();
                string status = ipv6 is null ? "NotApplicable" : "Present";
                Add(entity, "ipv6InterfaceIndex", ipv6?.Index, ipv6Source, valueStatus: status);
                string mtuStatus = ipv6 is null ? "NotApplicable" : ipv6.Mtu > 0 ? "Present" : "Unresolved";
                Add(entity, "ipv6Mtu", mtuStatus == "Present" ? ipv6?.Mtu : null, ipv6Source, "bytes", mtuStatus);
                CountMtu("ipv6", mtuStatus);
            }
            catch (Exception ex) when (ex is NetworkInformationException or UnauthorizedAccessException)
            {
                Add(entity, "ipv6InterfaceProperties", null, ipv6Source, valueStatus: "NotAccessible");
                CountMtu("ipv6", "NotAccessible");
            }

            void Add(string recordEntity, string field, object? value, string source, string? unit = null,
                string valueStatus = "Present") =>
                observations.Add(new Observation(recordEntity, field, value, source, observedAt, unit, valueStatus,
                    Classification: DataClassification.Restricted));
        }

        var summaryTime = DateTimeOffset.UtcNow;
        AddCount("sampledAdapters", sampledAdapters, InterfaceSource);
        AddCount("adaptersWithUnresolvedState", unresolvedStates, "NetworkInterface.OperationalStatus");
        AddCount("adaptersWithObservedIpv4Unicast", ipv4Observed, AddressSource);
        AddCount("adaptersWithObservedIpv6Unicast", ipv6Observed, AddressSource);
        AddCount("adaptersWithIncompleteAddressing", addressingIncomplete, AddressSource);
        AddCount("sampledIpv4UnicastAddresses", ipv4UnicastSampled, AddressSource);
        AddCount("sampledIpv6UnicastAddresses", ipv6UnicastSampled, AddressSource);
        AddCount("sampledIpv4UnicastWithKnownPrefix", ipv4PrefixesKnown, AddressSource);
        AddCount("sampledIpv6UnicastWithKnownPrefix", ipv6PrefixesKnown, AddressSource);
        AddCount("ipv4DhcpEnabledAdapters", dhcpEnabled, ipv4Source);
        AddCount("ipv4DhcpDisabledAdapters", dhcpDisabled, ipv4Source);
        AddCount("ipv4DhcpNotApplicableAdapters", dhcpNotApplicable, ipv4Source);
        AddCount("ipv4DhcpUnavailableAdapters", dhcpUnavailable, ipv4Source);
        foreach (var (family, source) in new[] { ("ipv4", ipv4Source), ("ipv6", ipv6Source) })
        {
            foreach (var status in new[] { "Present", "NotApplicable", "NotAccessible", "Unresolved" })
                AddCount(family + "Mtu" + status, mtuCoverage.GetValueOrDefault((family, status)), source);
        }

        void CountMtu(string family, string status) =>
            mtuCoverage[(family, status)] = mtuCoverage.GetValueOrDefault((family, status)) + 1;

        foreach (var (state, count) in states)
            AddCount("observedState" + state, count, "NetworkInterface.OperationalStatus");

        void AddCount(string field, int count, string source) =>
            observations.Add(new Observation("network:coverage", field, count, source, summaryTime, "count",
                EvidenceType: "Inferred", Classification: DataClassification.Restricted));

        return Task.FromResult(new Collection(RunStatus.Partial,
            "Local interface and IP configuration only. Routes, endpoint ownership and traffic are pending.",
            observations, truncated ? "NetworkInventoryLimit" : null));
    }

    private static IEnumerable<AdapterProbe> ReadLocalAdapters() =>
        NetworkInterface.GetAllNetworkInterfaces().Select(adapter => new AdapterProbe(adapter.Id, adapter.Name,
            adapter.NetworkInterfaceType, adapter.OperationalStatus, 0, () => ReadAddresses(adapter),
            () => ReadIpv4(adapter), () => ReadIpv6(adapter), () => adapter.Speed));

    private static Ipv4Settings? ReadIpv4(NetworkInterface adapter)
    {
        if (!OperatingSystem.IsWindows() || !adapter.Supports(NetworkInterfaceComponent.IPv4))
            return null;

        var properties = adapter.GetIPProperties().GetIPv4Properties();
        return new Ipv4Settings(properties.Index, properties.Mtu, properties.IsDhcpEnabled);
    }

    private static Ipv6Settings? ReadIpv6(NetworkInterface adapter)
    {
        if (!OperatingSystem.IsWindows() || !adapter.Supports(NetworkInterfaceComponent.IPv6))
            return null;

        var properties = adapter.GetIPProperties().GetIPv6Properties();
        return new Ipv6Settings(properties.Index, properties.Mtu);
    }

    private static IEnumerable<AddressEntry> ReadAddresses(NetworkInterface adapter)
    {
        // The OS supplies local configuration. No DNS resolution or connections are made.
        var properties = adapter.GetIPProperties();
        foreach (var address in properties.UnicastAddresses)
            yield return new AddressEntry("unicast", address.Address, address.PrefixLength);
        foreach (var address in properties.GatewayAddresses)
            yield return new AddressEntry("gateway", address.Address);
        foreach (var address in properties.DnsAddresses)
            yield return new AddressEntry("dns", address);
    }

    internal sealed record AdapterProbe(string Id, string Name, NetworkInterfaceType Type, OperationalStatus Status,
        long Speed, Func<IEnumerable<AddressEntry>> ReadAddresses, Func<Ipv4Settings?> ReadIpv4, Func<Ipv6Settings?> ReadIpv6,
        Func<long>? ReadSpeed = null);

    internal sealed record Ipv4Settings(int Index, int Mtu, bool DhcpEnabled);

    internal sealed record Ipv6Settings(int Index, int Mtu);

    internal sealed record AddressEntry(string Role, IPAddress Address, int? PrefixLength = null);
}
