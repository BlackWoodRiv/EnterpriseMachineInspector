using System.Text.Json;
using EMI.Application.Analysis;

internal static class ConfigurationSourceOwnershipTests
{
    internal static void Run(Action<bool, string> check)
    {
        Guid rootA = new(1, 0, 0, new byte[8]), rootB = new(2, 0, 0, new byte[8]),
             outsider = new(3, 0, 0, new byte[8]), first = new(4, 0, 0, new byte[8]),
             second = new(5, 0, 0, new byte[8]), ownerA = new(6, 0, 0, new byte[8]),
             ownerB = new(7, 0, 0, new byte[8]);
        var rows = new ConfigurationSourceClaim[]
        {
            new(rootA, first, ownerA), new(rootA, first, ownerA),
            new(rootA, second, ownerA), new(rootA, second, ownerB),
            new(rootB, first, ownerB), new(rootB, second, null), new(rootB, second, ownerA),
            new(outsider, first, ownerA), new(rootA, Guid.Empty, ownerA),
        };
        var result = ConfigurationSourceOwnership.Summarize([rootA, rootB, rootA], rows);
        check(result == new ConfigurationSourceOwnershipCounts(2, 4, 2, 1, 1, 1, 1),
            "Approved root/source pairs remain separate, duplicate claims are harmless, conflicts and gaps are not owned");
        check(ConfigurationSourceOwnership.Summarize([rootB, rootA], rows.Reverse().ToArray()) == result,
            "Aggregate counts are independent of input order");
        check(ConfigurationSourceOwnership.Summarize([], rows) is
            { ApprovedRoots: 0, ObservedSources: 0, OutOfScopeRows: 8, InvalidRows: 1 },
            "An absent approval set does not authorize sources");
        check(ConfigurationSourceOwnership.Summarize([Guid.Empty, rootA], rows) is
            { InvalidApproval: true, Owned: 0 } &&
            ConfigurationSourceOwnership.Summarize([rootA],
                Enumerable.Repeat(rows[0], ConfigurationSourceOwnership.MaximumClaims + 1).ToArray()) is
            { LimitExceeded: true, ObservedSources: 0 },
            "Invalid approval and excessive input fail closed before returning counts");
        check(!JsonSerializer.Serialize(result).Contains(ownerA.ToString(), StringComparison.Ordinal),
            "Opaque owner identifiers are not emitted");
    }
}
