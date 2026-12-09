using EMI.Domain;

namespace EMI.Abstractions;

/// <summary>Checks an operation against scan consent and charges its allowance before I/O.</summary>
public interface IScopedOperationAuthorizer
{
    OperationConsentAudit TryCharge(OperationRequest request);
}
