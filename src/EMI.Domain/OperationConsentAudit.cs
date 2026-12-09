namespace EMI.Domain;

/// <summary>
/// Metadata for a consent decision. Raw resource identifiers and approval payloads
/// are intentionally absent because they can contain protected information.
/// </summary>
public sealed record OperationConsentAudit(
    Guid? ScanId, string? ModuleId, ScopedOperation? Operation,
    OperationBudgetUnit? RequestedUnit, long? RequestedLimit,
    Guid? ConsentId, DateTimeOffset EvaluatedAtUtc, OperationConsentResult Decision);
