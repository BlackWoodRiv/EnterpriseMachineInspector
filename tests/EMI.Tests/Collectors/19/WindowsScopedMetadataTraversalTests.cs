using System.Text.Json;
using EMI.Application;
using EMI.Domain;
using EMI.Infrastructure.Windows.Collectors;

internal static class WindowsScopedMetadataTraversalTests
{
    private static void CheckExactContentConsent(Action<bool, string> check)
    {
        var scan = Guid.NewGuid();
        var now = DateTimeOffset.UtcNow;
        check(WindowsExplicitDataText.TrySelect(@"D:\Owned\appsettings.json", [@"D:\Owned"], out var selected) &&
            selected is not null, "Exact explicitly selected text file is normalized");
        var file = selected!;
        var request = WindowsExplicitDataText.ContentRequest(scan, file);
        check(request.Scope.Operation == ScopedOperation.FileContent &&
            request.Budget == new OperationBudget(OperationBudgetUnit.Bytes, ExplicitTextSelectionLimits.MaximumFileBytes + 1L),
            "Content request binds exact file format and the bounded probe byte");
        var approval = new OperationApproval(Guid.NewGuid(), request.Scope, request.Budget, now, now.AddMinutes(2));
        int reads = 0;
        InferenceResult Read(WindowsExplicitDataText.Selection choice, CancellationToken token,
            out WindowsExplicitDataText.Metadata? metadata)
        {
            reads++;
            metadata = null;
            return new("FixtureRead", choice.Format, 0, []);
        }
        InferenceResult Run(ScanOperationConsent authorizer, Guid operation, WindowsExplicitDataText.Selection choice) =>
            WindowsExplicitDataText.ReadAuthorizedCore(authorizer, operation, choice, default, out _, Read);
        var none = new ScanOperationConsent(scan, [], TimeProvider.System);
        check(Run(none, scan, file).Coverage == "ContentConsentRequiresConsent" && reads == 0,
            "No implicit read without a trusted explicit approval");
        var metadataRequest = request with { Scope = request.Scope with { Operation = ScopedOperation.FileMetadata } };
        var metadataOnly = new ScanOperationConsent(scan, [approval with { Scope = metadataRequest.Scope }], TimeProvider.System);
        check(Run(metadataOnly, scan, file).Coverage == "ContentConsentRequiresConsent" && reads == 0,
            "File metadata approval cannot authorize content");
        var owner = new ScanOperationConsent(scan, [approval], TimeProvider.System);
        check(Run(owner, scan, file with { Name = "other.json" }).Coverage == "ContentConsentRequiresConsent" &&
            Run(owner, Guid.NewGuid(), file).Coverage == "ContentConsentScopeMismatch" && reads == 0,
            "Other files and other scans cannot reuse content consent");
        check(Run(owner, scan, file).Coverage == "FixtureRead" &&
            Run(owner, scan, file).Coverage == "ContentConsentBudgetExceeded" && reads == 1,
            "Exactly one read consumes the full bounded byte allowance even if no data is returned");
        var shortBudget = new ScanOperationConsent(scan, [approval with { Budget = new(OperationBudgetUnit.Bytes, 1) }],
            TimeProvider.System);
        check(Run(shortBudget, scan, file).Coverage == "ContentConsentBudgetExceeded" && reads == 1,
            "An insufficient allowance never opens a file");
        var expired = new ScanOperationConsent(scan,
            [approval with { ApprovedAt = now.AddMinutes(-3), ExpiresAt = now.AddMinutes(-1) }], TimeProvider.System);
        check(Run(expired, scan, file).Coverage == "ContentConsentOutsideApprovalWindow" && reads == 1,
            "Expired approvals never open a file");
        using var cancel = new CancellationTokenSource();
        cancel.Cancel();
        bool cancelled = false;
        try { WindowsExplicitDataText.ReadAuthorizedCore(owner, scan, file, cancel.Token, out _, Read); }
        catch (OperationCanceledException) { cancelled = true; }
        check(cancelled && reads == 1, "Cancellation occurs before authorization or file access");
    }

    private static void CheckExactFileIdentityConsent(Action<bool, string> check)
    {
        var scan = Guid.NewGuid();
        var now = DateTimeOffset.UtcNow;
        var a = new WindowsExplicitDataText.Selection(@"D:\Owned", "a.txt", InferenceInput.Text);
        var b = new WindowsExplicitDataText.Selection(@"D:\Owned", "b.txt", InferenceInput.Text);
        var request = WindowsApprovedFileIdentity.Request(scan, a, b);
        var approval = new OperationApproval(Guid.NewGuid(), request.Scope, request.Budget, now, now.AddMinutes(1));
        var owner = new ScanOperationConsent(scan, [approval], TimeProvider.System);
        var none = new ScanOperationConsent(scan, [], TimeProvider.System);
        var id = new WindowsApprovedFileIdentity.Identity(123, 456, 789);
        var first = new WindowsApprovedFileIdentity.Sample(id, "Present", "DaclProtected", "Present");
        var second = new WindowsApprovedFileIdentity.Sample(id with { Low = 999 }, "Present", null, "NotAccessible");
        int reads = 0;
        (WindowsApprovedFileIdentity.Sample, WindowsApprovedFileIdentity.Sample) Provider(
            WindowsExplicitDataText.Selection x, WindowsExplicitDataText.Selection y, CancellationToken token)
        {
            reads++;
            return (first, second);
        }
        Collection Run(ScanOperationConsent consent, WindowsExplicitDataText.Selection x, WindowsExplicitDataText.Selection y) =>
            WindowsApprovedFileIdentity.ReadCore(consent, scan, x, y, default, Provider);
        check(Run(none, a, b).ErrorCode == "IdentityConsentRequiresConsent" &&
            Run(owner, a, b with { Name = "c.txt" }).ErrorCode == "IdentityConsentRequiresConsent" && reads == 0,
            "An exact pair is authorized before any native file opens");
        var result = Run(owner, a, b);
        check(result.Observations.Any(row => row.Field == "identityComparison" && row.Value is "DifferentObservedIdentity") &&
            result.Observations.Any(row => row.Field == "aclShape" && row.Value is "DaclProtected") &&
            result.Observations.Any(row => row.Field == "aclShape" && row.ValueStatus == "NotAccessible") &&
            Run(owner, a, b).ErrorCode == "IdentityConsentBudgetExceeded" && reads == 1,
            "Independent ACL denial retains identity evidence and a second read is denied");
        check(result.Observations.All(row => row.Classification == DataClassification.Restricted &&
            row.Value is not WindowsApprovedFileIdentity.Identity &&
            !Convert.ToString(row.Value)!.Contains("456", StringComparison.Ordinal)),
            "No raw native identity is exported");
        var same = WindowsApprovedFileIdentity.Project(first, first, now);
        var missing = WindowsApprovedFileIdentity.Project(first, second with { FileIdentity = null }, now);
        check(same.Observations.Any(row => row.Value is "SameObservedIdentity") &&
            missing.Observations.Any(row => row.Value is "NotComparable"), "Comparison requires two valid identities");
        check(WindowsApprovedFileIdentity.AclLabel(0, false) == "DaclNotPresent" &&
            WindowsApprovedFileIdentity.AclLabel(4, false) == "NullDacl" &&
            WindowsApprovedFileIdentity.AclLabel(0x1004, true) == "DaclProtected" &&
            WindowsApprovedFileIdentity.AclLabel(4, true) == "DaclNotProtected",
            "Coarse DACL structure is distinct from access rights");
        bool rejected = false;
        try { WindowsApprovedFileIdentity.Request(scan, a, b with { Root = @"E:\Other" }); }
        catch (ArgumentException) { rejected = true; }
        check(rejected, "The pair cannot cross an explicitly selected folder");
    }

    internal static void Run(Action<bool, string> check)
    {
        CheckExactFileIdentityConsent(check);
        CheckExactContentConsent(check);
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
