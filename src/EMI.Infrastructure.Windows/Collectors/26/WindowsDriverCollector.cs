using EMI.Abstractions;
using EMI.Domain;
using Snapshot = EMI.Infrastructure.Windows.Collectors.WindowsServiceCollector.ServiceSnapshot;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed class WindowsDriverCollector : ICollector
{
    private const string Source = "Service Control Manager:EnumServicesStatusExW(SERVICE_DRIVER)";
    private readonly Func<bool> isSupported;
    private readonly Func<CancellationToken, Snapshot> takeSnapshot;

    public WindowsDriverCollector() : this(OperatingSystem.IsWindows, WindowsServiceCollector.ReadLocalDrivers)
    {
    }

    internal WindowsDriverCollector(Func<bool> isSupported, Func<CancellationToken, Snapshot> takeSnapshot)
    {
        this.isSupported = isSupported;
        this.takeSnapshot = takeSnapshot;
    }

    public CollectorDescriptor Descriptor { get; } = new("26", "Drivers");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!isSupported())
            return Task.FromResult(new Collection(RunStatus.NotSupported, "Live collection requires Windows.", []));

        var snapshot = takeSnapshot(cancellationToken);
        var observations = new List<Observation>
        {
            new("localDrivers", "observedDriverCount", snapshot.Services.Count, Source, snapshot.ObservedAtUtc, "count")
        };
        int supportedTypeCount = 0;
        foreach (var driver in snapshot.Services)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string entity = $"driver:{driver.Name}";
            string? kind = driver.ServiceType switch
            {
                1 => "Kernel",
                2 => "FileSystem",
                8 => "FileSystemRecognizer",
                _ => null
            };
            if (kind is not null) supportedTypeCount++;
            string? state = WindowsServiceCollector.DescribeState(driver.State);
            observations.Add(new Observation(entity, "name", driver.Name, Source, snapshot.ObservedAtUtc));
            observations.Add(new Observation(entity, "displayName", driver.DisplayName, Source, snapshot.ObservedAtUtc));
            observations.Add(new Observation(entity, "typeCode", driver.ServiceType, Source, snapshot.ObservedAtUtc));
            observations.Add(new Observation(entity, "type", kind, Source, snapshot.ObservedAtUtc,
                ValueStatus: kind is null ? "Unresolved" : "Present"));
            observations.Add(new Observation(entity, "stateCode", driver.State, Source, snapshot.ObservedAtUtc));
            observations.Add(new Observation(entity, "state", state, Source, snapshot.ObservedAtUtc,
                ValueStatus: state is null ? "Unresolved" : "Present"));
        }

        observations.Add(new Observation("localDrivers:coverage", "sampledDriverTypesKnown",
            supportedTypeCount, Source, snapshot.ObservedAtUtc, "count", EvidenceType: "Inferred"));
        observations.Add(new Observation("localDrivers:coverage", "sampledDriverTypesUnresolved",
            snapshot.Services.Count - supportedTypeCount, Source, snapshot.ObservedAtUtc, "count", EvidenceType: "Inferred"));
        observations.Add(new Observation("localDrivers:coverage", "driverSampleTruncated",
            snapshot.Truncated, Source, snapshot.ObservedAtUtc, EvidenceType: "Inferred"));

        return Task.FromResult(new Collection(RunStatus.Partial,
            "Visible local SCM driver services. PnP devices, driver packages and binaries were not queried.", observations,
            snapshot.Truncated ? "DriverEnumerationLimit" : null));
    }
}
