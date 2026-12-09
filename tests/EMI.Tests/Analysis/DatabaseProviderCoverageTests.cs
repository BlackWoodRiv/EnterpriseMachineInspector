using System.Text.Json;
using EMI.Application.Analysis;

internal static class DatabaseProviderCoverageTests
{
    internal static void Run(Action<bool, string> check)
    {
        CheckBackupAndHealthWindow(check);
        CheckConnectionMetadataShape(check);
        CheckRedactedConnectionMetadata(check);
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
    private static void CheckBackupAndHealthWindow(Action<bool, string> check)
    {
        const DatabaseMeasurementCoverage observed = DatabaseMeasurementCoverage.Observed;
        const DatabaseMeasurementCoverage partial = DatabaseMeasurementCoverage.Partial;
        const DatabaseMeasurementCoverage unavailable = DatabaseMeasurementCoverage.Unavailable;
        const DatabaseMeasurementCoverage cancelled = DatabaseMeasurementCoverage.Cancelled;
        var start = new DateTimeOffset(2026, 12, 9, 8, 0, 0, TimeSpan.Zero);
        var end = start.AddHours(2);
        DatabaseBackupHealthWindowResult Evaluate(BackupWindowEvidence backup, HealthWindowEvidence health) =>
            DatabaseBackupHealthWindow.Evaluate(start, end, backup, health);

        var missing = Evaluate(new(unavailable), new(cancelled));
        var zero = Evaluate(new(observed, 0), new(observed, 0, 0));
        check(missing is { Backup.SuccessfulBackups: null, Health.FailedChecks: null,
                LatestObservedBackupAgeAtEnd: null } &&
            missing.Backup.Coverage == unavailable && missing.Health.Coverage == cancelled &&
            zero is { Backup.SuccessfulBackups: 0, Health.FailedChecks: 0, LatestObservedBackupAgeAtEnd: null },
            "Database coverage preserves unavailable, cancelled and explicitly observed zero as different evidence");
        var slice = DatabaseBackupHealthWindow.Evaluate(
            start.ToOffset(TimeSpan.FromHours(-5)), end.ToOffset(TimeSpan.FromHours(5)),
            new(partial, 1, start.AddMinutes(30).ToOffset(TimeSpan.FromHours(3))),
            new(partial, 4, 1));
        check(slice.WindowStartUtc.Offset == TimeSpan.Zero && slice.WindowEndUtc == end &&
            slice.Backup.LatestSuccess?.Offset == TimeSpan.Zero &&
            slice.LatestObservedBackupAgeAtEnd == TimeSpan.FromMinutes(90) &&
            slice.Backup.Coverage == partial && slice.Health is { Coverage: partial, CompletedChecks: 4, FailedChecks: 1 },
            "Partial snapshot counters and backup age retain actual observed coverage and one UTC window");
        check(Evaluate(new(observed, 1, end), new(observed, 1, 0)).LatestObservedBackupAgeAtEnd == TimeSpan.Zero &&
            Evaluate(new(partial), new(partial)).LatestObservedBackupAgeAtEnd is null,
            "An actually observed zero backup age cannot be confused with an unavailable age");

        static bool Reject(Action operation)
        {
            try { operation(); }
            catch (ArgumentException) { return true; }
            return false;
        }
        check(Reject(() => Evaluate(new(observed, 1, end.AddTicks(1)), new(unavailable))) &&
            Reject(() => Evaluate(new(observed, 1), new(unavailable))),
            "A declared successful backup requires a latest observation inside the measurement window");
        check(Reject(() => Evaluate(new(cancelled, 0), new(unavailable))) &&
            Reject(() => Evaluate(new(unavailable), new(cancelled, 0, 0))) &&
            Reject(() => Evaluate(new(unavailable), new(observed, 1, 2))),
            "Unavailable or cancelled windows cannot contain fabricated counters and failures cannot exceed observations");
        check(Reject(() => DatabaseBackupHealthWindow.Evaluate(end, start, new(unavailable), new(unavailable))) &&
            Reject(() => DatabaseBackupHealthWindow.Evaluate(start, start.AddDays(367),
                new(unavailable), new(unavailable))) &&
            Reject(() => Evaluate(new(observed, DatabaseBackupHealthWindow.MaxObservations + 1, start),
                new(unavailable))),
            "Window duration and normalized evidence counts have explicit bounds");
    }

    private static void CheckRedactedConnectionMetadata(Action<bool, string> check)
    {
        const ConnectionMetadataCoverage observed = ConnectionMetadataCoverage.Observed;
        const ConnectionFieldKind server = ConnectionFieldKind.ServerReference;
        const ConnectionFieldKind embedded = ConnectionFieldKind.EmbeddedSource;
        const ConnectionFieldKind driver = ConnectionFieldKind.DriverReference;
        foreach (var (provider, label, expected) in new (string, string, ConnectionFieldKind)[]
        {
            ("Microsoft.Data.SqlClient", " network address ", server),
            ("Npgsql", "Host", server),
            ("MySqlConnector", "Server", server),
            ("Oracle.ManagedDataAccess.Client", "Data Source", server),
            ("MongoDB.Driver", "Host", server),
            ("StackExchange.Redis", "Host", server),
            ("FirebirdSql.Data.FirebirdClient", "DataSource", server),
            ("Microsoft.Data.Sqlite", "Filename", embedded),
            ("System.Data.Odbc", "Driver", driver),
            ("System.Data.OleDb", "Provider", driver)
        })
        {
            var result = ConnectionMetadataShape.NormalizeRedactedFields(provider, observed,
                [label, label, "User ID", "Password", "Access Token", "PRIVATE-CANARY"]);
            check(result is { Status: RedactedConnectionMetadataStatus.Observed, Profile.ObservedKinds.Count: 1 } &&
                result.Profile.ObservedKinds.Single() == expected && result.Profile.OutOfScopeKindCount == 0 &&
                !System.Text.Json.JsonSerializer.Serialize(result).Contains("PRIVATE-CANARY", StringComparison.Ordinal),
                "A recognized redacted field maps once to a fixed provider shape without credential markers or input labels");
        }

        var sourceDenied = ConnectionMetadataShape.NormalizeRedactedFields("Npgsql",
            ConnectionMetadataCoverage.AccessDenied, []);
        check(sourceDenied is { Status: RedactedConnectionMetadataStatus.AccessDenied,
                Profile: { Provider: DatabaseProviderFamily.PostgreSqlProtocol, ObservedKinds.Count: 0 } } &&
            ConnectionMetadataShape.NormalizeRedactedFields(null, observed, []) is
                { Status: RedactedConnectionMetadataStatus.Absent, Profile: null } &&
            ConnectionMetadataShape.NormalizeRedactedFields("Unknown.Driver", observed, ["Host"]) is
                { Status: RedactedConnectionMetadataStatus.Unsupported, Profile: null },
            "Provider family evidence and source denial stay distinct from absent or unsupported declarations");
        var incomplete = ConnectionMetadataShape.NormalizeRedactedFields("Npgsql", observed, ["Port", "SSL Mode"]);
        check(incomplete is { Status: RedactedConnectionMetadataStatus.Incomplete } &&
            incomplete.Profile!.ObservedKinds.SequenceEqual([ConnectionFieldKind.PortOption, ConnectionFieldKind.EncryptionOption]) &&
            ConnectionMetadataShape.NormalizeRedactedFields(null, observed, ["Host"]) is
                { Status: RedactedConnectionMetadataStatus.Incomplete, Profile: null },
            "Validated options survive an incomplete declaration without inventing a provider or reference");
        check(ConnectionMetadataShape.NormalizeRedactedFields("Npgsql", observed, ["Host", "Password=PRIVATE-CANARY"]) is
                { Status: RedactedConnectionMetadataStatus.Malformed, Profile: null } &&
            ConnectionMetadataShape.NormalizeRedactedFields("Npgsql;Host=PRIVATE-CANARY", observed, ["Host"]) is
                { Status: RedactedConnectionMetadataStatus.Malformed, Profile: null } &&
            ConnectionMetadataShape.NormalizeRedactedFields("Npgsql", ConnectionMetadataCoverage.AccessDenied, ["Host"]) is
                { Status: RedactedConnectionMetadataStatus.Malformed, Profile: null },
            "Value-bearing fragments and fields attributed to a denied source are rejected before reporting");
        check(ConnectionMetadataShape.NormalizeRedactedFields("Npgsql", observed,
                Enumerable.Repeat<string?>("Host", ConnectionMetadataShape.MaxInputFields + 1).ToArray()) is
                { Status: RedactedConnectionMetadataStatus.Malformed, Profile: null },
            "Oversized marker lists fail without partial metadata");
    }

    private static void CheckConnectionMetadataShape(Action<bool, string> check)
    {
        const ConnectionMetadataCoverage observed = ConnectionMetadataCoverage.Observed;
        const ConnectionFieldKind embedded = ConnectionFieldKind.EmbeddedSource;
        const ConnectionFieldKind server = ConnectionFieldKind.ServerReference;
        const ConnectionFieldKind timeout = ConnectionFieldKind.TimeoutOption;
        const ConnectionFieldKind driver = ConnectionFieldKind.DriverReference;
        const ConnectionFieldKind encryption = ConnectionFieldKind.EncryptionOption;

        var sqlite = ConnectionMetadataShape.Summarize(DatabaseProviderFamily.Sqlite, observed,
            [timeout, server, embedded, server]);
        check(sqlite.ObservedKinds.SequenceEqual([embedded, timeout]) && sqlite.OutOfScopeKindCount == 1,
            "Embedded database metadata remains distinct from server shapes, with duplicate categories bounded");
        var network = ConnectionMetadataShape.Summarize(DatabaseProviderFamily.PostgreSqlProtocol, observed,
            [encryption, server, timeout, embedded]);
        var generic = ConnectionMetadataShape.Summarize(DatabaseProviderFamily.GenericOdbc, observed,
            [driver, server, timeout, encryption]);
        check(network.ObservedKinds.SequenceEqual([server, encryption, timeout]) && network.OutOfScopeKindCount == 1 &&
            generic.ObservedKinds.SequenceEqual([timeout, driver]) && generic.OutOfScopeKindCount == 2,
            "Server and generic driver categories never expose connection values or infer a connection route");

        var denied = ConnectionMetadataShape.Summarize(DatabaseProviderFamily.SqlServer, ConnectionMetadataCoverage.AccessDenied, []);
        check(denied is { Coverage: ConnectionMetadataCoverage.AccessDenied, ObservedKinds.Count: 0 } &&
            ConnectionMetadataShape.Summarize(DatabaseProviderFamily.SqlServer, observed, []).Coverage == observed,
            "An absent observed field list and lack of access remain distinct");

        static bool Reject(Action operation)
        {
            try { operation(); }
            catch (ArgumentException) { return true; }
            return false;
        }
        check(Reject(() => ConnectionMetadataShape.Summarize(DatabaseProviderFamily.SqlServer,
                ConnectionMetadataCoverage.AccessDenied, [server])) &&
            Reject(() => ConnectionMetadataShape.Summarize(DatabaseProviderFamily.SqlServer, observed, [(ConnectionFieldKind)999])) &&
            Reject(() => ConnectionMetadataShape.Summarize(DatabaseProviderFamily.SqlServer, observed,
                Enumerable.Repeat(server, ConnectionMetadataShape.MaxInputFields + 1))),
            "Denied scopes, unknown field kinds and oversized inputs fail closed");
    }

}
