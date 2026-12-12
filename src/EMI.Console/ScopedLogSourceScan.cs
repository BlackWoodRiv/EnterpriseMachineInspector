using EMI.Application;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Infrastructure.Windows.Collectors;

internal static class ScopedLogSourceScan
{
    internal static ScopedApplicationLogSourceCollector Create(string root, string relativeFile,
        ApplicationLogSourceKind kind, TimeProvider clock)
    {
        var scope = Guid.NewGuid();
        var now = clock.GetUtcNow();
        var approval = new LogSourceApproval(scope, Guid.NewGuid(), kind, now, now.AddMinutes(2));
        var request = WindowsLogSourceMetadataProvider.CreateRequest(scope, root, relativeFile);
        var authorizer = new ScanOperationConsent(scope,
            [new OperationApproval(Guid.NewGuid(), request.Scope, request.Budget, now, approval.ExpiresAt)], clock);
        var provider = new WindowsLogSourceMetadataProvider(approval, root, relativeFile, authorizer, clock);
        return new ScopedApplicationLogSourceCollector(scope, [approval], provider.ReadAsync, clock);
    }
    internal static WindowsLogDirectoryCollector CreateDirectory(string root, ApplicationLogSourceKind kind, TimeProvider clock)
    {
        var scope = Guid.NewGuid();
        var now = clock.GetUtcNow();
        var expires = now.AddMinutes(2);
        var request = WindowsLogDirectoryCollector.CreateRequest(scope, root);
        var authorizer = new ScanOperationConsent(scope,
            [new OperationApproval(Guid.NewGuid(), request.Scope, request.Budget, now, expires)], clock);
        return new WindowsLogDirectoryCollector(scope, root, kind, expires, authorizer, clock);
    }
}
