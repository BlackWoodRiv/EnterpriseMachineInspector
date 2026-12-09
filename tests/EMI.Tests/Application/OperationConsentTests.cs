using EMI.Application;
using EMI.Domain;

internal static class OperationConsentTests
{
    public static void Run(Action<bool, string> check)
    {
        var scope = new OperationScope(Guid.NewGuid(), "19", ScopedOperation.FileContent, "fixture/root/item");
        var budget = new OperationBudget(OperationBudgetUnit.Bytes, 512);
        var request = new OperationRequest(scope, budget);
        var now = new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero);
        var approval = new OperationApproval(Guid.NewGuid(), scope, budget, now, now.AddMinutes(1));

        void Expect(OperationConsentResult expected, OperationRequest input, OperationApproval? grant,
            string description, DateTimeOffset? at = null) =>
            check(OperationConsentEvaluator.Evaluate(input, grant, at ?? now) == expected, description);

        Expect(OperationConsentResult.Approved, request, approval, "Exact bounded operation is approved at issuance");
        Expect(OperationConsentResult.Approved, request with { Budget = budget with { Limit = 1 } }, approval,
            "A smaller budget is approved");
        Expect(OperationConsentResult.RequiresConsent, request, null, "Missing consent fails closed");
        Expect(OperationConsentResult.OutsideApprovalWindow, request, approval, "Expiry is exclusive", approval.ExpiresAt);
        Expect(OperationConsentResult.OutsideApprovalWindow, request, approval, "Future approval is inactive", now.AddTicks(-1));
        Expect(OperationConsentResult.InvalidApproval, request, approval with { ExpiresAt = now },
            "An inverted or empty approval window fails closed");
        Expect(OperationConsentResult.InvalidApproval, request, approval with { ConsentId = Guid.Empty },
            "Approval requires a consent identifier");

        foreach (var otherScope in new[]
        {
            scope with { ScanId = Guid.NewGuid() },
            scope with { ModuleId = "18" },
            scope with { Operation = ScopedOperation.FileMetadata },
            scope with { ResourceId = "fixture/root/item/child" },
            scope with { ResourceId = "fixture/root/Item" }
        })
        {
            Expect(OperationConsentResult.ScopeMismatch, request with { Scope = otherScope }, approval,
                "Consent is bound to the exact scan, module, operation and resource");
        }

        Expect(OperationConsentResult.BudgetExceeded, request with { Budget = budget with { Limit = 513 } },
            approval, "Over-budget request is rejected");
        Expect(OperationConsentResult.BudgetExceeded,
            request with { Budget = budget with { Unit = OperationBudgetUnit.Items } },
            approval, "Different budget units cannot authorize a request");
        Expect(OperationConsentResult.InvalidRequest, request with { Budget = budget with { Limit = -1 } },
            approval, "Negative request budget fails closed");
        Expect(OperationConsentResult.InvalidRequest, request with { Scope = scope with { Operation = 0 } },
            approval, "Undefined operation fails closed");
        Expect(OperationConsentResult.InvalidRequest, request with { Scope = scope with { ModuleId = "99" } },
            approval, "Unrecognized module fails closed");
    }
}
