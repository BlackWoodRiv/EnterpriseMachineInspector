using System.Text.Json;
using EMI.Application;
using EMI.Domain;
using EMI.Infrastructure.Windows.Security;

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

        const string privateResource = "FAKE-PRIVATE-RESOURCE";
        var protectedScope = scope with { ResourceId = privateResource };
        var protectedRequest = request with { Scope = protectedScope };
        var protectedApproval = approval with { Scope = protectedScope };
        var audited = OperationConsentEvaluator.EvaluateForAudit(
            protectedRequest, protectedApproval, now.ToOffset(TimeSpan.FromHours(2)));
        check(audited is
            {
                Decision: OperationConsentResult.Approved, ModuleId: "19", Operation: ScopedOperation.FileContent,
                RequestedUnit: OperationBudgetUnit.Bytes, RequestedLimit: 512
            } && audited.ScanId == scope.ScanId && audited.ConsentId == approval.ConsentId &&
            audited.EvaluatedAtUtc == now && audited.EvaluatedAtUtc.Offset == TimeSpan.Zero,
            "Approved audit decisions retain structured metadata and an unambiguous UTC timestamp");
        check(!JsonSerializer.Serialize(audited).Contains(privateResource, StringComparison.Ordinal),
            "Audit serialization excludes the resource identifier");

        var mismatched = OperationConsentEvaluator.EvaluateForAudit(protectedRequest, approval, now);
        check(mismatched is { Decision: OperationConsentResult.ScopeMismatch, ConsentId: null },
            "A different scope never borrows the approval identifier");
        var expired = OperationConsentEvaluator.EvaluateForAudit(protectedRequest, protectedApproval, approval.ExpiresAt);
        check(expired is { Decision: OperationConsentResult.OutsideApprovalWindow } &&
            expired.ConsentId == approval.ConsentId, "A matching expired approval remains traceable");
        var missing = OperationConsentEvaluator.EvaluateForAudit(protectedRequest, null, now);
        check(missing is { Decision: OperationConsentResult.RequiresConsent, ConsentId: null },
            "Missing approval is recorded as a consent decision");

        var invalid = OperationConsentEvaluator.EvaluateForAudit(
            new OperationRequest(new(Guid.Empty, "FAKE-INVALID-MODULE", (ScopedOperation)99, privateResource),
                new((OperationBudgetUnit)99, 123)), protectedApproval, now);
        check(invalid is
            {
                Decision: OperationConsentResult.InvalidRequest, ScanId: null, ModuleId: null,
                Operation: null, RequestedUnit: null, RequestedLimit: null, ConsentId: null
            }, "Invalid request metadata stays out of the audit record");

        CheckCumulativeBudget(check, request, approval, now);
        CheckScanOwnership(check, request, approval, now);
        CheckWindowsFileScope(check);
        WindowsFileTraversalTests.Run(check);
        WindowsScopedMetadataTraversalTests.Run(check);
    }

    private static void CheckCumulativeBudget(Action<bool, string> check, OperationRequest request,
        OperationApproval approval, DateTimeOffset now)
    {
        var clock = new ConsentClock(now);
        var budget = new OperationConsentBudget(approval, clock);
        OperationRequest Request(long limit) => request with { Budget = request.Budget with { Limit = limit } };

        check(budget.TryCharge(Request(400)).Decision == OperationConsentResult.Approved,
            "An approved request charges its full requested amount");
        var overBudget = budget.TryCharge(Request(113));
        check(overBudget.Decision == OperationConsentResult.BudgetExceeded &&
            overBudget.ConsentId == approval.ConsentId && overBudget.RequestedLimit == 113,
            "Cumulative budget denial retains sanitized audit correlation");
        check(budget.TryCharge(Request(1) with { Scope = request.Scope with { ResourceId = "other-fixture" } })
            .Decision == OperationConsentResult.ScopeMismatch &&
            budget.TryCharge(Request(112)).Decision == OperationConsentResult.Approved,
            "Rejected requests leave the remaining amount available");
        check(budget.TryCharge(Request(1)).Decision == OperationConsentResult.BudgetExceeded,
            "No further positive request fits an exhausted budget");

        var concurrent = new OperationConsentBudget(approval, clock);
        var decisions = new OperationConsentResult[16];
        Parallel.For(0, decisions.Length, i => decisions[i] = concurrent.TryCharge(Request(64)).Decision);
        check(decisions.Count(decision => decision == OperationConsentResult.Approved) == 8 &&
            decisions.Count(decision => decision == OperationConsentResult.BudgetExceeded) == 8,
            "Competing calls cannot collectively exceed the approval");

        var expiring = new OperationConsentBudget(approval, clock);
        clock.UtcNow = approval.ExpiresAt;
        check(expiring.TryCharge(Request(1)).Decision == OperationConsentResult.OutsideApprovalWindow,
            "A charge at expiry cannot consume still-available capacity");
    }

    private static void CheckScanOwnership(Action<bool, string> check, OperationRequest request,
        OperationApproval approval, DateTimeOffset now)
    {
        var clock = new ConsentClock(now);
        var otherScope = request.Scope with { ResourceId = "fixture/other" };
        var otherApproval = approval with { ConsentId = Guid.NewGuid(), Scope = otherScope };
        var owner = new ScanOperationConsent(request.Scope.ScanId, [approval, otherApproval], clock);
        var fullCharge = owner.TryCharge(request);
        check(fullCharge.Decision == OperationConsentResult.Approved && fullCharge.ConsentId == approval.ConsentId &&
            owner.TryCharge(request).Decision == OperationConsentResult.BudgetExceeded,
            "The scan owner keeps one budget per approved scope across requests");
        var otherCharge = owner.TryCharge(request with { Scope = otherScope });
        check(otherCharge.Decision == OperationConsentResult.Approved && otherCharge.ConsentId == otherApproval.ConsentId,
            "A distinct explicitly approved resource keeps an independent budget");
        check(owner.TryCharge(request with { Scope = otherScope with { ResourceId = "fixture/other/child" } })
            is { Decision: OperationConsentResult.RequiresConsent, ConsentId: null },
            "An unapproved resource receives no grant metadata");
        check(owner.TryCharge(request with { Scope = request.Scope with { ScanId = Guid.NewGuid() } })
            is { Decision: OperationConsentResult.ScopeMismatch, ConsentId: null },
            "Requests for a different scan cannot charge this scan's budgets");
        check(owner.TryCharge(request with { Scope = request.Scope with { ScanId = Guid.Empty } })
            .Decision == OperationConsentResult.InvalidRequest, "Malformed requests retain the invalid outcome");

        bool Rejects(params OperationApproval[] grants)
        {
            try
            {
                _ = new ScanOperationConsent(request.Scope.ScanId, grants, clock);
                return false;
            }
            catch (ArgumentException error)
            {
                return error.ParamName == "approvals";
            }
        }

        check(Rejects(approval, otherApproval with { ConsentId = approval.ConsentId }) &&
            Rejects(approval, approval with { ConsentId = Guid.NewGuid() }),
            "Duplicate approvals cannot multiply the budget for a scope");
        check(Rejects(approval with { Scope = approval.Scope with { ScanId = Guid.NewGuid() } }) &&
            Rejects(approval with { ExpiresAt = approval.ApprovedAt }),
            "Cross-scan approvals and malformed consent windows are rejected on initialization");
    }

    private static void CheckWindowsFileScope(Action<bool, string> check)
    {
        check(WindowsFileScope.TryCreateResourceId("c:/Approved/", "Area/Record.txt", out var path) &&
            path == @"C:\Approved\Area\Record.txt", "Drive and separators normalize while component case stays exact");
        check(WindowsFileScope.TryCreateResourceId(@"D:\", @".data\file.txt", out var rooted) &&
            rooted == @"D:\.data\file.txt", "An approved drive root and dot-prefixed name remain addressable");
        check(WindowsFileScope.TryCreateResourceId(@"D:\Root", @"Data\File.txt", out var upper) &&
            WindowsFileScope.TryCreateResourceId(@"D:\Root", @"data\file.txt", out var lower) && upper != lower,
            "Distinct path casing is preserved for case-sensitive directories");

        foreach (var child in new[]
        {
            "", ".", "..", @"..\outside.txt", @"sub\..\file.txt", @"\rooted.txt", @"C:relative.txt",
            @"D:\elsewhere.txt", @"\\server\share\file", @"\\?\D:\file",
            @"sub\\file.txt", @"sub\", "file.txt:stream", "file?.txt", "file*",
            "directory. ", "name.", "name ", " CON.txt", "NUL.txt", "ConIn$.txt", "COM¹.log",
            "LPT9 .log", "control\0character"
        })
        {
            check(!WindowsFileScope.TryCreateResourceId(@"D:\Approved", child, out var rejected) && rejected is null,
                $"Invalid Win32 descendant syntax is rejected: {JsonSerializer.Serialize(child)}");
        }

        foreach (var root in new[]
        {
            "", @"D:relative", @"\Approved", @"\\server\share", @"\\?\D:\Approved",
            @"D:\root\..", @"D:\NUL", @"D:\two\\separators", @"D:\part:stream"
        })
        {
            check(!WindowsFileScope.TryCreateResourceId(root, "safe.txt", out var rejected) && rejected is null,
                $"Invalid approved root syntax is rejected: {root}");
        }
    }

    private sealed class ConsentClock(DateTimeOffset utcNow) : TimeProvider
    {
        public DateTimeOffset UtcNow { get; set; } = utcNow;

        public override DateTimeOffset GetUtcNow() => UtcNow;
    }
}
