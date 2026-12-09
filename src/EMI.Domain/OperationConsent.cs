namespace EMI.Domain;

public enum ScopedOperation
{
    FileMetadata = 1,
    FileContent,
    NetworkShareRead,
    DiagnosticSession,
    DatabaseConnect,
    DatabaseCatalog,
    HttpProbe,
    OnlineAdvisory,
    CertificateRevocation
}

public enum OperationBudgetUnit
{
    Items = 1,
    Bytes,
    Milliseconds
}

public sealed record OperationScope(
    Guid ScanId, string ModuleId, ScopedOperation Operation, string ResourceId);

public sealed record OperationBudget(OperationBudgetUnit Unit, long Limit);

public sealed record OperationRequest(OperationScope Scope, OperationBudget Budget);

/// <summary>
/// An explicit approval from a trusted consent workflow. Resource identifiers must be
/// canonicalized by the operation's adapter before an approval or request is constructed.
/// </summary>
public sealed record OperationApproval(
    Guid ConsentId, OperationScope Scope, OperationBudget Budget,
    DateTimeOffset ApprovedAt, DateTimeOffset ExpiresAt);

public enum OperationConsentResult
{
    RequiresConsent,
    InvalidRequest,
    InvalidApproval,
    OutsideApprovalWindow,
    ScopeMismatch,
    BudgetExceeded,
    Approved
}
