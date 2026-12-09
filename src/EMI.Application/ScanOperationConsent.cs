using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application;

/// <summary>
/// Owns the cumulative budgets for a single scan. Construct this once from trusted
/// approvals before starting scoped I/O, then share it with the scan's adapters.
/// </summary>
public sealed class ScanOperationConsent : IScopedOperationAuthorizer
{
    private readonly Guid scanId;
    private readonly TimeProvider clock;
    private readonly Dictionary<OperationScope, OperationConsentBudget> budgets = new();

    public ScanOperationConsent(Guid scanId, IEnumerable<OperationApproval> approvals, TimeProvider clock)
    {
        if (scanId == Guid.Empty)
            throw new ArgumentException("A scan identifier is required.", nameof(scanId));
        ArgumentNullException.ThrowIfNull(approvals);
        ArgumentNullException.ThrowIfNull(clock);
        this.scanId = scanId;
        this.clock = clock;

        var consentIds = new HashSet<Guid>();
        foreach (var approval in approvals)
        {
            if (approval.Scope.ScanId != scanId || !OperationConsentEvaluator.IsValidApproval(approval))
                throw new ArgumentException("An approval is invalid for this scan.", nameof(approvals));
            if (!consentIds.Add(approval.ConsentId) ||
                !budgets.TryAdd(approval.Scope, new OperationConsentBudget(approval, clock)))
                throw new ArgumentException("Multiple approvals cannot share an identifier or scope.", nameof(approvals));
        }
    }

    /// <summary>
    /// Checks and charges the matching budget, or returns a denial with sanitized metadata.
    /// </summary>
    public OperationConsentAudit TryCharge(OperationRequest request)
    {
        if (budgets.TryGetValue(request.Scope, out var budget))
            return budget.TryCharge(request);

        var audit = OperationConsentEvaluator.EvaluateForAudit(request, null, clock.GetUtcNow());
        return request.Scope.ScanId != scanId && audit.Decision == OperationConsentResult.RequiresConsent
            ? audit with { Decision = OperationConsentResult.ScopeMismatch }
            : audit;
    }
}
