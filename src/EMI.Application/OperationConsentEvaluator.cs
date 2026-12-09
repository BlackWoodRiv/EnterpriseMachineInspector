using EMI.Domain;

namespace EMI.Application;

public static class OperationConsentEvaluator
{
    /// <summary>
    /// Evaluates a single request against trusted approval data. The caller must enforce
    /// cumulative budgets and operating-system permissions at the I/O boundary.
    /// </summary>
    public static OperationConsentResult Evaluate(
        OperationRequest request, OperationApproval? approval, DateTimeOffset now)
    {
        if (!IsValid(request.Scope, request.Budget))
            return OperationConsentResult.InvalidRequest;
        if (approval is null)
            return OperationConsentResult.RequiresConsent;
        if (!IsValidApproval(approval))
            return OperationConsentResult.InvalidApproval;
        if (now < approval.ApprovedAt || now >= approval.ExpiresAt)
            return OperationConsentResult.OutsideApprovalWindow;
        if (request.Scope != approval.Scope)
            return OperationConsentResult.ScopeMismatch;
        if (request.Budget.Unit != approval.Budget.Unit || request.Budget.Limit > approval.Budget.Limit)
            return OperationConsentResult.BudgetExceeded;

        return OperationConsentResult.Approved;
    }

    /// <summary>
    /// Evaluates a request and returns its decision with sanitized correlation metadata.
    /// The caller is responsible for sending this record to a protected audit sink.
    /// </summary>
    public static OperationConsentAudit EvaluateForAudit(
        OperationRequest request, OperationApproval? approval, DateTimeOffset now)
    {
        var decision = Evaluate(request, approval, now);
        var scope = request.Scope;
        var budget = request.Budget;
        bool validBudget = IsValidBudget(budget);
        Guid? consentId = approval is not null && approval.Scope == scope &&
            decision is not (OperationConsentResult.InvalidRequest or OperationConsentResult.InvalidApproval)
            ? approval.ConsentId
            : null;

        return new(
            scope.ScanId == Guid.Empty ? null : scope.ScanId,
            FindModuleId(scope.ModuleId),
            Enum.IsDefined(scope.Operation) ? scope.Operation : null,
            validBudget ? budget.Unit : null,
            validBudget ? budget.Limit : null,
            consentId,
            now.ToUniversalTime(),
            decision);
    }

    internal static bool IsValidApproval(OperationApproval approval) =>
        approval.ConsentId != Guid.Empty && IsValid(approval.Scope, approval.Budget) &&
        approval.ExpiresAt > approval.ApprovedAt;

    private static bool IsValid(OperationScope scope, OperationBudget budget) =>
        scope.ScanId != Guid.Empty &&
        FindModuleId(scope.ModuleId) is not null &&
        Enum.IsDefined(scope.Operation) &&
        !string.IsNullOrWhiteSpace(scope.ResourceId) &&
        IsValidBudget(budget);

    private static string? FindModuleId(string moduleId) =>
        Catalog.All.FirstOrDefault(module => module.Id == moduleId)?.Id;

    private static bool IsValidBudget(OperationBudget budget) =>
        Enum.IsDefined(budget.Unit) && budget.Limit > 0;
}
