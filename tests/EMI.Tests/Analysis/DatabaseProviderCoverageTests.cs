using System.Text.Json;
using EMI.Application.Analysis;

internal static class DatabaseProviderCoverageTests
{
    internal static void Run(Action<bool, string> check)
    {
        string?[] evidence =
        [
            "Microsoft.Data.SqlClient", "System.Data.SqlClient", "Microsoft.Data.SqlClient",
            "Npgsql", "Npgsql.EntityFrameworkCore.PostgreSQL", "npgsql", "UnknownSentinel.Provider",
            null, "", " \t", "Npgsql ", "UNSAFE_SENTINEL=value", "Npgsql\nDriver",
            new string('X', DatabaseProviderCatalog.MaxInvariantLength + 1),
        ];

        var counts = DatabaseProviderCoverage.Summarize(evidence);
        check(counts == new DatabaseProviderCoverageCounts(5, 2, 2, 3, 3, 1, false),
            "Provider coverage: count exact evidence and deduplicate only supported family coverage");
        check(DatabaseProviderCoverage.Summarize(evidence.Reverse().ToArray()) == counts,
            "Provider coverage: order does not change totals");
        check(DatabaseProviderCoverage.Summarize(["System.Data.Odbc", "System.Data.OleDb"]) is
            { ExactMatches: 2, DistinctKnownFamilies: 2 },
            "Provider coverage: separately supported generic families have distinct coverage");
        check(DatabaseProviderCoverage.Summarize(["Ｎpgsql", "Npgsql/driver", ".Npgsql", "Npgsql."]) is
            { InvalidRows: 4, ExactMatches: 0 },
            "Provider coverage: malformed identifier syntax never becomes a catalog match");
        check(DatabaseProviderCoverage.Summarize([]) == default,
            "Provider coverage: empty evidence means no coverage");
        string result = JsonSerializer.Serialize(counts);
        check(!result.Contains("Npgsql", StringComparison.OrdinalIgnoreCase) &&
            !result.Contains("Sentinel", StringComparison.OrdinalIgnoreCase) &&
            !result.Contains("SqlServer", StringComparison.OrdinalIgnoreCase),
            "Provider coverage: serialized results contain neither raw hints nor family labels");
        check(DatabaseProviderCoverage.Summarize(
            [new string('A', DatabaseProviderCatalog.MaxInvariantLength), new string(' ', DatabaseProviderCatalog.MaxInvariantLength + 1)]) is
            { UnknownRows: 1, OversizedRows: 1 },
            "Provider coverage: enforce the size boundary before classifying a hint");
        var maximum = Enumerable.Repeat<string?>("Npgsql", DatabaseProviderCoverage.MaximumEvidenceRows).ToArray();
        check(DatabaseProviderCoverage.Summarize(maximum) is
            { ExactMatches: DatabaseProviderCoverage.MaximumEvidenceRows, DistinctKnownFamilies: 1, LimitExceeded: false },
            "Provider coverage: accepts the exact input-row boundary");
        check(DatabaseProviderCoverage.Summarize([.. maximum, "Npgsql"]) ==
            new DatabaseProviderCoverageCounts(0, 0, 0, 0, 0, 0, true),
            "Provider coverage: rejects excessive inputs without partial totals");
    }
}
