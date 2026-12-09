using EMI.Domain;

namespace EMI.Application;

/// <summary>Counts recorded operation decisions without exposing audit correlation metadata.</summary>
public sealed record OperationAuditSummary(
    int Total, int RequiresConsent, int InvalidRequest, int InvalidApproval,
    int OutsideApprovalWindow, int ScopeMismatch, int BudgetExceeded, int Approved)
{
    public const int MaximumRecords = 4096;

    /// <summary>
    /// Returns null when the sequence contains an invalid decision or more than 4096 records.
    /// These are counts of supplied outcomes, not fresh authorization decisions.
    /// </summary>
    public static OperationAuditSummary? TryCreate(IEnumerable<OperationConsentAudit> audits)
    {
        ArgumentNullException.ThrowIfNull(audits);
        int total = 0, requiresConsent = 0, invalidRequest = 0, invalidApproval = 0,
            outsideWindow = 0, scopeMismatch = 0, budgetExceeded = 0, approved = 0;

        foreach (var audit in audits)
        {
            if (total == MaximumRecords || audit is null)
                return null;

            switch (audit.Decision)
            {
                case OperationConsentResult.RequiresConsent: requiresConsent++; break;
                case OperationConsentResult.InvalidRequest: invalidRequest++; break;
                case OperationConsentResult.InvalidApproval: invalidApproval++; break;
                case OperationConsentResult.OutsideApprovalWindow: outsideWindow++; break;
                case OperationConsentResult.ScopeMismatch: scopeMismatch++; break;
                case OperationConsentResult.BudgetExceeded: budgetExceeded++; break;
                case OperationConsentResult.Approved: approved++; break;
                default: return null;
            }
            total++;
        }

        return new(total, requiresConsent, invalidRequest, invalidApproval,
            outsideWindow, scopeMismatch, budgetExceeded, approved);
    }
}
