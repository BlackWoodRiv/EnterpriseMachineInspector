using EMI.Domain;

namespace EMI.Application;

/// <summary>
/// Accounts for one approval's cumulative limit. The caller must share one instance
/// per approval across competing operations and authorize before every I/O request.
/// </summary>
public sealed class OperationConsentBudget(OperationApproval approval, TimeProvider clock)
{
    private readonly object gate = new();
    private long remaining = approval.Budget.Limit;

    /// <summary>
    /// Checks and charges a request atomically. Approved amounts stay charged even
    /// if the I/O fails, because the adapter may already have used part of the budget.
    /// </summary>
    public OperationConsentAudit TryCharge(OperationRequest request)
    {
        lock (gate)
        {
            var audit = OperationConsentEvaluator.EvaluateForAudit(request, approval, clock.GetUtcNow());
            if (audit.Decision != OperationConsentResult.Approved)
                return audit;
            if (request.Budget.Limit > remaining)
                return audit with { Decision = OperationConsentResult.BudgetExceeded };

            remaining -= request.Budget.Limit;
            return audit;
        }
    }
}
