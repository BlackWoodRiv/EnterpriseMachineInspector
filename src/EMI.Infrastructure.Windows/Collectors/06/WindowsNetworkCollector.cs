using System.Net;
using System.Net.NetworkInformation;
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
        foreach (var adapter in adapters.Take(MaximumAdapters))
        {
            cancellationToken.ThrowIfCancellationRequested();
            string entity = "adapter:" + adapter.Id;
            var observedAt = DateTimeOffset.UtcNow;
            observations.Add(new Observation(entity, "name", adapter.Name, InterfaceSource, observedAt));
            observations.Add(new Observation(entity, "interfaceType", adapter.Type.ToString(), InterfaceSource, observedAt));
            observations.Add(new Observation(entity, "operationalStatus", adapter.Status.ToString(), InterfaceSource, observedAt));
            observations.Add(new Observation(entity, "linkSpeed", adapter.Speed >= 0 ? adapter.Speed : null,
                "NetworkInterface.Speed", observedAt, "bits/second", adapter.Speed >= 0 ? "Present" : "Unresolved"));

            try
            {
                var addresses = adapter.ReadAddresses().Take(MaximumAddressesPerAdapter + 1).ToArray();
                bool addressLimit = addresses.Length > MaximumAddressesPerAdapter;
                truncated |= addressLimit;
                observations.Add(new Observation(entity, "addressLimitReached", addressLimit, AddressSource, observedAt));
                foreach (var entry in addresses.Take(MaximumAddressesPerAdapter))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    string address = entry.Address.ToString();
                    string addressEntity = $"{entity}/{entry.Role}/{address}";
                    observations.Add(new Observation(addressEntity, "address", address, AddressSource, observedAt));
                    observations.Add(new Observation(addressEntity, "addressFamily", entry.Address.AddressFamily.ToString(),
                        AddressSource, observedAt));
                    if (entry.PrefixLength is int prefix)
                        observations.Add(new Observation(addressEntity, "prefixLength", prefix, AddressSource, observedAt, "bits"));
                }
            }
            catch (Exception ex) when (ex is NetworkInformationException or UnauthorizedAccessException)
            {
                observations.Add(new Observation(entity, "ipConfiguration", null, AddressSource,
                    DateTimeOffset.UtcNow, ValueStatus: "NotAccessible"));
            }
        }

        return Task.FromResult(new Collection(RunStatus.Partial,
            "Local interface and IP configuration only. Routes, endpoint ownership and traffic are pending.",
            observations, truncated ? "NetworkInventoryLimit" : null));
    }

    private static IEnumerable<AdapterProbe> ReadLocalAdapters() =>
        NetworkInterface.GetAllNetworkInterfaces().Select(adapter => new AdapterProbe(adapter.Id, adapter.Name,
            adapter.NetworkInterfaceType, adapter.OperationalStatus, adapter.Speed, () => ReadAddresses(adapter)));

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
        long Speed, Func<IEnumerable<AddressEntry>> ReadAddresses);

    internal sealed record AddressEntry(string Role, IPAddress Address, int? PrefixLength = null);
}
