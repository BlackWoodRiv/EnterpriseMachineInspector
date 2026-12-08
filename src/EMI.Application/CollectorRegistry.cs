using EMI.Abstractions;

namespace EMI.Application;

public sealed class CollectorRegistry
{
    private readonly Dictionary<string, ICollector> collectors = new(StringComparer.Ordinal);

    public CollectorRegistry(IEnumerable<ICollector> registrations)
    {
        foreach (var collector in registrations)
        {
            string id = collector.Descriptor.Id;
            if (!Catalog.All.Any(module => module.Id == id))
                throw new ArgumentException($"Collector '{id}' is absent from the module catalog.", nameof(registrations));
            if (!collectors.TryAdd(id, collector))
                throw new ArgumentException($"Collector '{id}' is already registered.", nameof(registrations));
        }
    }

    public ICollector? Find(string id) => collectors.GetValueOrDefault(id);
}
