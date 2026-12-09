using System.Text.Json;
using EMI.Application.Analysis;

internal static class ApprovedApplicationRootCoverageTests
{
    internal static void Run(Action<bool, string> check)
    {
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
        check(!JsonSerializer.Serialize(evidence).Contains(a.ToString(), StringComparison.Ordinal),
            "Only coverage counts, not root identities, are exposed");
    }
}
