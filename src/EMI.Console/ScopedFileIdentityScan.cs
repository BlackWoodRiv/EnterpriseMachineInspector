using EMI.Abstractions;
using EMI.Application;
using EMI.Domain;
using EMI.Infrastructure.Windows.Collectors;

internal sealed class ScopedFileIdentityScan : ICollector
{
    private readonly Guid operation = Guid.NewGuid();
    private readonly WindowsExplicitDataText.Selection first;
    private readonly WindowsExplicitDataText.Selection second;
    private readonly ScanOperationConsent consent;

    internal ScopedFileIdentityScan(WindowsExplicitDataText.Selection first,
        WindowsExplicitDataText.Selection second, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(clock);
        var request = WindowsApprovedFileIdentity.Request(operation, first, second);
        this.first = first;
        this.second = second;
        var approvedAt = clock.GetUtcNow();
        consent = new ScanOperationConsent(operation, [
            new OperationApproval(Guid.NewGuid(), request.Scope, request.Budget, approvedAt, approvedAt.AddMinutes(2))
        ], clock);
    }

    public CollectorDescriptor Descriptor { get; } = new("19", "File system");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken) =>
        Task.FromResult(WindowsApprovedFileIdentity.Read(consent, operation, first, second, cancellationToken));
}
