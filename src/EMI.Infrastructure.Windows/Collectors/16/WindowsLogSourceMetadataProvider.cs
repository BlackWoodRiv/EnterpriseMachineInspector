using EMI.Abstractions;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Infrastructure.Windows.Security;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>One explicitly mapped local log source. Only file attributes are opened after
/// an exact module-16 metadata consent charge. No enumeration or file contents are read.</summary>
public sealed class WindowsLogSourceMetadataProvider
{
    private readonly LogSourceApproval approval;
    private readonly OperationRequest request;
    private readonly IScopedOperationAuthorizer authorizer;
    private readonly TimeProvider clock;
    private readonly Func<string, CancellationToken, ApplicationLogSourceState> probe;

    public WindowsLogSourceMetadataProvider(LogSourceApproval approval, string root, string relativeFile,
        IScopedOperationAuthorizer authorizer, TimeProvider clock)
        : this(approval, root, relativeFile, authorizer, clock, Probe) { }

    internal WindowsLogSourceMetadataProvider(LogSourceApproval approval, string root, string relativeFile,
        IScopedOperationAuthorizer authorizer, TimeProvider clock,
        Func<string, CancellationToken, ApplicationLogSourceState> probe)
    {
        if (approval.Scope == Guid.Empty || approval.Source == Guid.Empty ||
            !Enum.IsDefined(approval.Kind) || approval.GrantedAt == default ||
            approval.ExpiresAt <= approval.GrantedAt)
            throw new ArgumentException("Expected an exact valid log source approval.", nameof(approval));
        this.approval = approval;
        request = CreateRequest(approval.Scope, root, relativeFile);
        this.authorizer = authorizer ?? throw new ArgumentNullException(nameof(authorizer));
        this.clock = clock ?? throw new ArgumentNullException(nameof(clock));
        this.probe = probe ?? throw new ArgumentNullException(nameof(probe));
    }

    public static OperationRequest CreateRequest(Guid scanId, string root, string relativeFile)
    {
        if (scanId == Guid.Empty || string.IsNullOrWhiteSpace(root) ||
            string.IsNullOrWhiteSpace(relativeFile) ||
            !WindowsFileScope.TryCreateResourceId(root, relativeFile, out var path))
            throw new ArgumentException("Expected a safe exact local log-file resource.");
        return new(new(scanId, "16", ScopedOperation.FileMetadata, path), new(OperationBudgetUnit.Items, 1));
    }

    public ValueTask<LogSourceDeclaration?> ReadAsync(LogSourceApproval requested, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var started = clock.GetUtcNow();
        if (requested != approval || started < approval.GrantedAt || started >= approval.ExpiresAt)
            return ValueTask.FromResult<LogSourceDeclaration?>(null);
        if (authorizer.TryCharge(request).Decision != OperationConsentResult.Approved)
            return ValueTask.FromResult<LogSourceDeclaration?>(null);

        token.ThrowIfCancellationRequested();
        var before = clock.GetUtcNow();
        if (before < started || before >= approval.ExpiresAt)
            return ValueTask.FromResult<LogSourceDeclaration?>(null);

        var state = probe(request.Scope.ResourceId, token);
        token.ThrowIfCancellationRequested();
        var completed = clock.GetUtcNow();
        if (completed < before || completed >= approval.ExpiresAt || !Enum.IsDefined(state))
            return ValueTask.FromResult<LogSourceDeclaration?>(null);

        // The category is operator-supplied; an attributes-only open does not prove a logging framework is active.
        return ValueTask.FromResult<LogSourceDeclaration?>(new(approval.Scope, approval.Source, approval.Kind, state, completed));
    }

    private static ApplicationLogSourceState Probe(string path, CancellationToken token)
    {
        if (!OperatingSystem.IsWindows()) return ApplicationLogSourceState.Unsupported;
        int split = path.LastIndexOf('\\');
        try
        {
            using var parent = WindowsDirectoryBoundary.OpenApprovedRoot(path[..Math.Max(3, split)]);
            token.ThrowIfCancellationRequested();
            using var file = parent.OpenAttributesOnlyFile(path[(split + 1)..]);
            token.ThrowIfCancellationRequested();
            return ApplicationLogSourceState.Declared;
        }
        catch (UnauthorizedAccessException) { return ApplicationLogSourceState.AccessDenied; }
        catch (IOException) { return ApplicationLogSourceState.NotCollected; }
    }
}
