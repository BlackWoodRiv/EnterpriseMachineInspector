using System.Text.Json;
using EMI.Application.Analysis;

internal static class IisTopologyCoverageTests
{
    internal static void Run(Action<bool, string> check)
    {
        var a = Guid.Parse("cd703100-6fc1-4677-9023-ec8d18560001");
        var b = Guid.Parse("cd703100-6fc1-4677-9023-ec8d18560002");
        var c = Guid.Parse("cd703100-6fc1-4677-9023-ec8d18560003");
        var pool = Guid.Parse("cd703100-6fc1-4677-9023-ec8d18560004");
        var otherPool = Guid.Parse("cd703100-6fc1-4677-9023-ec8d18560005");

        var topology = IisTopologyCoverage.Summarize([a, b, c], [pool, otherPool],
            [new(a, pool), new(b, pool), new(b, otherPool), new(a, pool)]);
        check(topology == new IisTopologyCounts(3, 2, 3, 0, 0, 1, 0, 0, 1, false),
            "IIS topology: multiple sites may share a pool, and one site may link to several pools");

        var incomplete = IisTopologyCoverage.Summarize([a, a, Guid.Empty], [pool, pool],
            [new(a, otherPool), new(a, otherPool), new(c, pool), new(a, null), new(null, pool),
                new(Guid.Empty, pool), null]);
        check(incomplete == new IisTopologyCounts(1, 1, 0, 2, 2, 1, 2, 3, 1, false),
            "IIS topology: distinguish dangling endpoints, missing evidence, malformed and duplicate rows");
        check(IisTopologyCoverage.Summarize([a], [a], [new(a, a)]) is { LinkedClaims: 1, InvalidRows: 0 },
            "IIS topology: site and pool membership slots are typed, not self-edge aliases");
        check(IisTopologyCoverage.Summarize([a], [pool], []) is
            { LinkedClaims: 0, DanglingClaims: 0, MissingEndpointRows: 0, SitesWithoutVerifiedLink: 1 },
            "IIS topology: no claim is lack of verified link, not proof of a dangling or missing endpoint");
        check(IisTopologyCoverage.Summarize([], [], []) == default,
            "IIS topology: empty scope does not invent entities or links");
        check(!JsonSerializer.Serialize(incomplete).Contains("cd703100", StringComparison.OrdinalIgnoreCase),
            "IIS topology: serialization contains counts only, never raw IDs");

        var bound = Enumerable.Repeat<IisSitePoolEvidence?>(new(a, pool), IisTopologyCoverage.MaximumClaims).ToArray();
        check(IisTopologyCoverage.Summarize([a], [pool], bound) is
            { LinkedClaims: 1, DuplicateClaims: IisTopologyCoverage.MaximumClaims - 1, LimitExceeded: false },
            "IIS topology: exact edge bound is accepted");
        check(IisTopologyCoverage.Summarize([a], [pool], [.. bound, new(a, pool)]) is
            { LimitExceeded: true, Sites: 0, Pools: 0, LinkedClaims: 0, DuplicateClaims: 0 } &&
            IisTopologyCoverage.Summarize(Enumerable.Repeat(a, IisTopologyCoverage.MaximumSites + 1).ToArray(),
                [pool], []) is { LimitExceeded: true, Sites: 0, Pools: 0 } &&
            IisTopologyCoverage.Summarize([a],
                Enumerable.Repeat(pool, IisTopologyCoverage.MaximumPools + 1).ToArray(), [])
                is { LimitExceeded: true, Sites: 0, Pools: 0 },
            "IIS topology: excessive inputs never yield partial totals");
    }
}
