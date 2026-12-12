using System.Text.Json;
using EMI.Application;
using EMI.Domain;
using EMI.Infrastructure.Windows.Collectors;

internal static class WindowsScopedMetadataTraversalTests
{
    internal static void Run(Action<bool, string> check)
    {
        var scanId = Guid.NewGuid();
        var clock = TimeProvider.System;
        var now = clock.GetUtcNow();
        var request = WindowsScopedMetadataTraversal.CreateRequest(scanId, "d:/Owned/", 2, 5);
        var grant = new OperationApproval(Guid.NewGuid(), request.Scope, request.Budget, now, now.AddMinutes(15));
        var owner = new ScanOperationConsent(scanId, [grant], clock);
        int reads = 0;
        var adapter = new WindowsScopedMetadataTraversal((root, depth, limit, _) =>
        {
            reads++;
            check(root == @"D:\Owned" && depth == 2 && limit == 5,
                "The approved canonical root and exact limits are passed to the reader");
            return new([], 0, 0, 0, 0, 0, false);
        });

        AuthorizedFileTraversal Run(string root, int depth, int entries, Guid? id = null) =>
            adapter.Walk(owner, id ?? scanId, root, depth, entries, default);

        check(Run(@"D:\Other", 2, 5) is { Audit.Decision: OperationConsentResult.RequiresConsent, Traversal: null } &&
            Run(@"D:\Owned", 3, 5) is { Audit.Decision: OperationConsentResult.RequiresConsent, Traversal: null } &&
            Run(@"D:\Owned", 2, 6) is { Audit.Decision: OperationConsentResult.BudgetExceeded, Traversal: null } &&
            Run(@"D:\Owned", 2, 5, Guid.NewGuid()) is
                { Audit.Decision: OperationConsentResult.ScopeMismatch, Traversal: null } &&
            reads == 0, "A different root, depth, budget or scan cannot open the directory");
        try
        {
            Run(@"D:\Owned\..", 2, 5);
            check(false, "A path with traversal must fail before reading");
        }
        catch (ArgumentException error)
        {
            check(error.ParamName == "root" && reads == 0, "Invalid root syntax is rejected before the adapter opens");
        }

        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        try
        {
            adapter.Walk(owner, scanId, @"D:\Owned", 2, 5, cancellation.Token);
            check(false, "A pre-cancelled traversal must fail");
        }
        catch (OperationCanceledException error)
        {
            check(error.CancellationToken == cancellation.Token && reads == 0,
                "Cancellation before approval does not consume allowance or open the directory");
        }

        var approved = Run(@"D:\Owned", 2, 5);
        check(approved is { Audit.Decision: OperationConsentResult.Approved, Traversal: not null } &&
            approved.Audit.ConsentId == grant.ConsentId && reads == 1,
            "Matching consent permits one bounded traversal");
        check(Run(@"D:\Owned", 2, 1) is { Audit.Decision: OperationConsentResult.BudgetExceeded, Traversal: null } &&
            reads == 1, "The adapter enforces the cumulative allowance before opening again");
        check(!JsonSerializer.Serialize(approved.Audit).Contains("Owned", StringComparison.Ordinal),
            "Audit metadata contains no scoped path");

        var exclusions = new[] { @"Private\Nested", "Restricted" };
        var scopedRequest = WindowsScopedMetadataTraversal.CreateRequest(scanId, @"D:\Owned", 2, 5, exclusions);
        var scopedGrant = new OperationApproval(Guid.NewGuid(), scopedRequest.Scope, scopedRequest.Budget, now, now.AddMinutes(15));
        var scopedOwner = new ScanOperationConsent(scanId, [scopedGrant], clock);
        int scopedReads = 0;
        var scoped = new WindowsScopedMetadataTraversal((root, depth, limit, token, excluded) =>
        {
            scopedReads++;
            check(excluded.SequenceEqual(exclusions) && root == @"D:\Owned" && depth == 2 && limit == 5,
                "The approved frozen exclusions and bounds reach the provider");
            return new([], 0, 0, 0, 0, 0, false);
        });
        check(scoped.Walk(scopedOwner, scanId, @"D:\Owned", 2, 5, default).Traversal is null &&
            scoped.Walk(scopedOwner, scanId, @"D:\Owned", 2, 5, default, ["Restricted"]).Traversal is null &&
            scopedReads == 0, "Removing exclusions cannot reuse approval");
        check(scoped.Walk(scopedOwner, scanId, @"D:\Owned", 2, 5, default,
            ["Restricted", @"Private\Nested"]).Audit.Decision == OperationConsentResult.Approved &&
            scopedReads == 1, "Order-independent exact exclusion policy is approved");
        foreach (var (depth, count) in new[] { (13, 5), (2, 20001) })
        {
            try
            {
                scoped.Walk(scopedOwner, scanId, @"D:\Owned", depth, count, default, exclusions);
                check(false, "Excessive traversal bounds must fail");
            }
            catch (ArgumentOutOfRangeException)
            {
                check(scopedReads == 1, "Excessive limits fail before provider access");
            }
        }
        try
        {
            scoped.Walk(scopedOwner, scanId, @"D:\Owned", 2, 5, default, [@"..\Outside"]);
            check(false, "Invalid exclusion path must fail");
        }
        catch (ArgumentException)
        {
            check(scopedReads == 1, "Invalid exclusion paths fail before provider access");
        }
    }
}
