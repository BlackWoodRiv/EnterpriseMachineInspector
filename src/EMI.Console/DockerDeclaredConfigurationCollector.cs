using EMI.Abstractions;
using EMI.Application.Analysis;
using EMI.Domain;

internal sealed class DockerDeclaredConfigurationCollector(ICollector inner, Collection supplied, TimeProvider clock) : ICollector
{
    public CollectorDescriptor Descriptor => inner.Descriptor;

    public async Task<Collection> CollectAsync(CancellationToken token)
    {
        var observed = await inner.CollectAsync(token).ConfigureAwait(false);
        token.ThrowIfCancellationRequested();
        return ContainerDeclaredConfigurationReport.Combine(observed, supplied, clock.GetUtcNow());
    }
}
