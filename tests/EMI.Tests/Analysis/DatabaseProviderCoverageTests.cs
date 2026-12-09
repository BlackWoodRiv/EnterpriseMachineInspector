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

        var ambiguity = DatabaseProviderCoverage.SummarizeAmbiguity([
            ["Npgsql", "Npgsql.EntityFrameworkCore.PostgreSQL"],
            ["System.Data.SqlClient"],
            ["Npgsql", "UnknownSentinel.Provider"],
            ["Npgsql", "Microsoft.Data.SqlClient", null],
            ["UnrecognizedSentinel", null], [], null
        ]);
        check(ambiguity == new DatabaseProviderAmbiguityCounts(2, 1, 1, 3, false),
            "Contradiction means competing known families within one group, not separate applications or incomplete hints");
        check(!JsonSerializer.Serialize(ambiguity).Contains("Sentinel", StringComparison.OrdinalIgnoreCase),
            "Ambiguity exposes aggregate counts only");
        check(DatabaseProviderCoverage.SummarizeAmbiguity([maximum, null]).ConsistentGroups == 1 &&
            DatabaseProviderCoverage.SummarizeAmbiguity([maximum, ["Npgsql"]]) ==
                new DatabaseProviderAmbiguityCounts(0, 0, 0, 0, true),
            "The evidence budget is global across all groups and never returns partial totals");
        check(DatabaseProviderCoverage.SummarizeAmbiguity(
            new IReadOnlyList<string?>?[DatabaseProviderCoverage.MaximumEvidenceRows + 1]).LimitExceeded,
            "An oversized set of empty groups is also bounded");

        var comparison = DatabaseProviderCoverage.CompareAmbiguity(
            [["Npgsql"], ["Npgsql", "System.Data.SqlClient"], [null]],
            [["Npgsql", "MissingSynthetic.Provider"], ["Npgsql"]]);
        check(comparison is { Baseline.ConflictingGroups: 1, Current.SupportedWithGapsGroups: 1 } &&
            comparison.Delta == new DatabaseProviderAmbiguityDelta(0, 1, -1, -1) &&
            !JsonSerializer.Serialize(comparison).Contains("MissingSynthetic", StringComparison.OrdinalIgnoreCase),
            "Comparing grouped provider hints produces signed counts without recording identities or names");
        check(DatabaseProviderCoverage.CompareAmbiguity([], [])?.Delta == default(DatabaseProviderAmbiguityDelta) &&
            DatabaseProviderCoverage.CompareAmbiguity([maximum, ["Npgsql"]], []) is null &&
            DatabaseProviderCoverage.CompareAmbiguity([], [maximum, ["Npgsql"]]) is null,
            "An empty comparison invents no evidence and either input limit rejects the comparison atomically");
        DatabaseMetadataPresence[] metadata =
        [
            new(true, true), new(true, false), new(false, true),
            new(false, false), new(true, true)
        ];
        var presence = DatabaseProviderCoverage.SummarizeMetadata(metadata);
        check(presence == new DatabaseMetadataPresenceCounts(2, 1, 1, 1, false) &&
            DatabaseProviderCoverage.SummarizeMetadata(metadata.Reverse().ToArray()) == presence,
            "Metadata presence counts all four independent declaration combinations, regardless of order");
        check(DatabaseProviderCoverage.SummarizeMetadata([]) == default,
            "Empty metadata evidence invents no declarations");
        var maximumMetadata = Enumerable.Repeat(new DatabaseMetadataPresence(false, true),
            DatabaseProviderCoverage.MaximumEvidenceRows).ToArray();
        check(DatabaseProviderCoverage.SummarizeMetadata(maximumMetadata) ==
            new DatabaseMetadataPresenceCounts(0, 0, DatabaseProviderCoverage.MaximumEvidenceRows, 0, false) &&
            DatabaseProviderCoverage.SummarizeMetadata([.. maximumMetadata, new(true, true)]) ==
            new DatabaseMetadataPresenceCounts(0, 0, 0, 0, true),
            "Metadata coverage enforces the exact row budget and rejects overflow atomically");
        bool nullRejected = false;
        try { DatabaseProviderCoverage.SummarizeMetadata(null!); }
        catch (ArgumentNullException) { nullRejected = true; }
        check(nullRejected, "Null metadata input is rejected rather than counted as absent declarations");

    }
}
