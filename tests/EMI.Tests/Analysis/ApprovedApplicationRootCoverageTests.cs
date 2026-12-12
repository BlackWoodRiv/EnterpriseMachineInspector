using System.Text.Json;
using EMI.Application.Analysis;
using EMI.Application;
using EMI.Domain;
using EMI.Infrastructure.Windows.Collectors;
using EMI.Infrastructure.Windows.Security;

internal static class ApprovedApplicationRootCoverageTests
{
    internal static void Run(Action<bool, string> check)
    {
        CheckNativeRootCollector(check);
        Guid a = new(101, 0, 0, new byte[8]), b = new(102, 0, 0, new byte[8]),
             c = new(103, 0, 0, new byte[8]), outside = new(104, 0, 0, new byte[8]),
             first = new(201, 0, 0, new byte[8]), second = new(202, 0, 0, new byte[8]);
        var rows = new ApplicationRootPlacement[]
        {
            new(a, first), new(a, second), new(a, first), new(b, first),
            new(outside, second), new(b, Guid.Empty),
        };
        var evidence = ApprovedApplicationRootCoverage.Summarize([a, b, c, a], rows);
        check(evidence == new ApplicationRootCounts(3, 2, 3, 1, 1, 1, 1) &&
            evidence.RootsWithoutApplicationObservations == 1,
            "Approved roots are distinct, but different applications at the same root and placements across roots survive");
        check(ApprovedApplicationRootCoverage.Summarize([c, b, a], rows.Reverse().ToArray()) == evidence,
            "The aggregate does not depend on root or placement order");
        check(ApprovedApplicationRootCoverage.Summarize([], rows) is
            { ApprovedRoots: 0, DistinctPlacements: 0, OutOfScopeRows: 5, InvalidPlacementRows: 1 },
            "Without approved coverage no placement is accepted");
        check(ApprovedApplicationRootCoverage.Summarize([a, Guid.Empty], rows) is
            { InvalidApproval: true, ApprovedRoots: 0, DistinctPlacements: 0 },
            "Invalid approval identifiers do not produce partial results");
        check(ApprovedApplicationRootCoverage.Summarize(
            Enumerable.Repeat(a, ApprovedApplicationRootCoverage.MaximumRoots + 1).ToArray(), rows) is
            { LimitExceeded: true, ApprovedRoots: 0 } &&
            ApprovedApplicationRootCoverage.Summarize([a],
                Enumerable.Repeat(rows[0], ApprovedApplicationRootCoverage.MaximumPlacements + 1).ToArray()) is
            { LimitExceeded: true, DistinctPlacements: 0 },
            "Budgets apply before deduplication to roots and observations");
        Guid denied = Guid.NewGuid(), conflict = Guid.NewGuid();
        var markerRows = new ApplicationRootMarkerEvidence[]
        {
            new(a, ApplicationMarkerCoverage.Observed, 2), new(a, ApplicationMarkerCoverage.Observed, 2),
            new(b, ApplicationMarkerCoverage.Observed, 0), new(c, ApplicationMarkerCoverage.Partial, 0),
            new(denied, ApplicationMarkerCoverage.AccessDenied, null),
            new(conflict, ApplicationMarkerCoverage.Observed, 2), new(conflict, ApplicationMarkerCoverage.Observed, 0),
            new(outside, ApplicationMarkerCoverage.Observed, 100),
            new(b, ApplicationMarkerCoverage.AccessDenied, 400), new(b, ApplicationMarkerCoverage.Observed, -1)
        };
        var roots = new[] { a, b, c, denied, conflict };
        var declarations = new ApplicationRootPlacement[]
        {
            new(a, first), new(a, second), new(a, second), new(b, first),
            new(c, first), new(denied, second), new(conflict, first)
        };
        var correlated = ApprovedApplicationRootCoverage.CorrelateMarkers(roots, declarations, markerRows);
        check(correlated == new ApplicationRootMarkerSummary(2, 1, 1, 1, 2, 1, 2, 3, 1),
            "Only authorized comparable markers link to declarations; zero, partial, denied, conflict and outside rows stay distinct.");
        check(ApprovedApplicationRootCoverage.CorrelateMarkers(roots, declarations, []) is
            { RootsWithoutObservedMetadata: 5, RootsWithObservedNoMarkers: 0, RootsWithMarkerEvidence: 0 },
            "Missing metadata is not a complete observation of zero markers.");
        check(ApprovedApplicationRootCoverage.CorrelateMarkers([a, Guid.Empty], declarations, markerRows).InvalidApproval &&
            ApprovedApplicationRootCoverage.CorrelateMarkers(roots, declarations,
                Enumerable.Repeat(markerRows[0], ApprovedApplicationRootCoverage.MaximumPlacements + 1).ToArray()).LimitExceeded &&
            !JsonSerializer.Serialize(correlated).Contains(a.ToString(), StringComparison.Ordinal),
            "Invalid scopes and oversized inputs fail closed; correlation exposes only counts.");
        check(!JsonSerializer.Serialize(evidence).Contains(a.ToString(), StringComparison.Ordinal),
            "Only coverage counts, not root identities, are exposed");
    }

    private static void CheckNativeRootCollector(Action<bool, string> check)
    {
        const string root = @"D:\Owned";
        var entries = new WindowsDirectoryListing([
            new("First.runtimeconfig.json", FileAttributes.Normal),
            new("First.deps.json", FileAttributes.Normal),
            new("Second.runtimeconfig.json", FileAttributes.Normal),
            new("Second.deps.json", FileAttributes.Normal),
            new("Orphan.deps.json", FileAttributes.Normal),
            new("Link.deps.json", FileAttributes.ReparsePoint),
            new("Folder.runtimeconfig.json", FileAttributes.Directory)], false);
        var sample = ApprovedApplicationRootCollector.Summarize(entries, default);
        check(sample is { Paired: 2, Unpaired: 1, ReparseSkipped: 1, Partial: true },
            "Two distinct paired marker stems in one approved root survive without opening files.");
        check(ApprovedApplicationRootCollector.Summarize(new([
                new("App.runtimeconfig.json", FileAttributes.Normal),
                new("app.deps.json", FileAttributes.Normal)], false), default) is { Paired: 0, Unpaired: 2 },
            "Case-sensitive candidate stems never collapse into a false pair.");
        check(ApprovedApplicationRootCollector.Summarize(new([
                new("App.deps.json", FileAttributes.Normal),
                new("App.DEPS.JSON", FileAttributes.Normal),
                new("App.runtimeconfig.json", FileAttributes.Normal)], false), default)
                is { Paired: 0, AmbiguousStems: 1, Partial: true },
            "Repeated same-family markers are ambiguous, not extra applications.");
        check(ApprovedApplicationRootCollector.Summarize(new([], true), default).Partial,
            "An entry limit is not a complete empty observation.");

        Guid scan = Guid.NewGuid();
        var clock = TimeProvider.System;
        var now = clock.GetUtcNow();
        var request = ApprovedApplicationRootCollector.Request(scan, root);
        var approval = new OperationApproval(Guid.NewGuid(), request.Scope, request.Budget, now, now.AddMinutes(1));
        var authorizer = new ScanOperationConsent(scan, [approval], clock);
        var selected = new[] { root, @"d:\Owned\", @"D:\Unapproved" };
        int reads = 0;
        var collector = new ApprovedApplicationRootCollector(scan, selected, authorizer, clock, () => true,
            (path, token) =>
            {
                token.ThrowIfCancellationRequested();
                reads++;
                check(path == root, "Only the exact approved canonical root is opened.");
                return entries;
            });
        selected[0] = @"D:\Changed";
        var result = collector.CollectAsync(default).GetAwaiter().GetResult();
        check(reads == 1 && result.Status == RunStatus.Partial &&
            result.Observations.Any(o => o is { Field: "duplicateApprovedRootCount", Value: 1 }) &&
            result.Observations.Any(o => o is { Field: "unauthorizedRootCount", Value: 1 }) &&
            result.Observations.Any(o => o is { Field: "rootsWithMultipleDeploymentCandidates", Value: 1 }),
            "The immutable normalized root selection is deduplicated and charged exactly once.");
        check(result.Observations.All(o => o.Classification == DataClassification.Restricted) &&
            !JsonSerializer.Serialize(result).Contains("Owned", StringComparison.Ordinal) &&
            !JsonSerializer.Serialize(result).Contains("First", StringComparison.Ordinal),
            "Root and marker names are excluded from restricted reports.");
        _ = collector.CollectAsync(default).GetAwaiter().GetResult();
        check(reads == 1, "An exhausted approval cannot reopen the directory.");
    }
}
