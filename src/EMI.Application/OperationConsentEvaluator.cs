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
        if (approval.ConsentId == Guid.Empty || !IsValid(approval.Scope, approval.Budget) ||
            approval.ExpiresAt <= approval.ApprovedAt)
            return OperationConsentResult.InvalidApproval;
        if (now < approval.ApprovedAt || now >= approval.ExpiresAt)
            return OperationConsentResult.OutsideApprovalWindow;
        if (request.Scope != approval.Scope)
            return OperationConsentResult.ScopeMismatch;
        if (request.Budget.Unit != approval.Budget.Unit || request.Budget.Limit > approval.Budget.Limit)
            return OperationConsentResult.BudgetExceeded;

        return OperationConsentResult.Approved;
    }

    private static bool IsValid(OperationScope scope, OperationBudget budget) =>
        scope.ScanId != Guid.Empty &&
        Catalog.All.Any(module => module.Id == scope.ModuleId) &&
        Enum.IsDefined(scope.Operation) &&
        !string.IsNullOrWhiteSpace(scope.ResourceId) &&
        Enum.IsDefined(budget.Unit) &&
        budget.Limit > 0;
}
