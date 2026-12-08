using EMI.Domain;

namespace EMI.Abstractions;

public interface ICollector
{
    CollectorDescriptor Descriptor { get; }

    Task<Collection> CollectAsync(CancellationToken cancellationToken);
}
