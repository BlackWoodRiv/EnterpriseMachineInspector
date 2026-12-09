using System.Text.Json;
using EMI.Application.Analysis;

internal static class DatabaseProviderCatalogTests
{
    public static void Run(Action<bool, string> check)
    {
        static DatabaseProviderClassification Known(DatabaseProviderFamily family) =>
            new(DatabaseProviderStatus.Known, family);
        var unspecified = new DatabaseProviderClassification(DatabaseProviderStatus.Unspecified, null);
        var unsupported = new DatabaseProviderClassification(DatabaseProviderStatus.Unsupported, null);

        check(new[] { "Microsoft.Data.SqlClient", "System.Data.SqlClient", "Microsoft.EntityFrameworkCore.SqlServer" }
            .All(name => DatabaseProviderCatalog.Classify(name) == Known(DatabaseProviderFamily.SqlServer)),
            "Exact SQL Server driver and provider names return one family without specifying an instance variant");
        check(new[] { "Npgsql", "Npgsql.EntityFrameworkCore.PostgreSQL" }
            .All(name => DatabaseProviderCatalog.Classify(name) == Known(DatabaseProviderFamily.PostgreSqlProtocol)),
            "PostgreSQL-compatible provider names do not identify a backend distribution");
        check(new[] { "Microsoft.Data.Sqlite", "System.Data.SQLite", "Microsoft.EntityFrameworkCore.Sqlite" }
            .All(name => DatabaseProviderCatalog.Classify(name) == Known(DatabaseProviderFamily.Sqlite)),
            "Exact SQLite provider names are recognized independent of artifacts or runtime");
        check(new[] { "MySqlConnector", "MySql.Data", "MySql.Data.MySqlClient", "Pomelo.EntityFrameworkCore.MySql" }
            .All(name => DatabaseProviderCatalog.Classify(name) == Known(DatabaseProviderFamily.MySqlProtocol)),
            "MySQL-compatible identifiers report a protocol without inferring the engine vendor");
        check(DatabaseProviderCatalog.Classify("Oracle.ManagedDataAccess.Client") == Known(DatabaseProviderFamily.Oracle)
            && DatabaseProviderCatalog.Classify("MongoDB.Driver") == Known(DatabaseProviderFamily.MongoDbProtocol)
            && DatabaseProviderCatalog.Classify("StackExchange.Redis") == Known(DatabaseProviderFamily.RedisProtocol)
            && DatabaseProviderCatalog.Classify("FirebirdSql.Data.FirebirdClient") == Known(DatabaseProviderFamily.Firebird),
            "Catalog covers selected Oracle, document, key-value and Firebird drivers without probing");
        check(DatabaseProviderCatalog.Classify("System.Data.Odbc") == Known(DatabaseProviderFamily.GenericOdbc)
            && DatabaseProviderCatalog.Classify("System.Data.OleDb") == Known(DatabaseProviderFamily.GenericOleDb),
            "Generic access technologies remain explicit without implying a database engine");
        check(new string?[] { null, "", " \t\r\n" }.All(name => DatabaseProviderCatalog.Classify(name) == unspecified),
            "Missing provider labels are unspecified, not unsupported");
        check(new[] { "npgsql", " Npgsql", "Npgsql ", "ThirdParty.Npgsql", "Npgsql;Version=1", "SQLite",
                "Microsoft.Data.SqlClient.SqlConnection, Microsoft.Data.SqlClient", "Npgsql\0", "Ｎpgsql" }
            .All(name => DatabaseProviderCatalog.Classify(name) == unsupported),
            "Case, spacing, qualifiers, aliases, control characters and lookalikes are never normalized to a match");
        check(DatabaseProviderCatalog.Classify(new string(' ', DatabaseProviderCatalog.MaxInvariantLength)) == unspecified
            && DatabaseProviderCatalog.Classify(new string(' ', DatabaseProviderCatalog.MaxInvariantLength + 1)) == unsupported,
            "Input bounds apply before inspecting whitespace");
        const string unsupportedLabel = "Npgsql;Data Source=FixtureOnly";
        var classified = DatabaseProviderCatalog.Classify(unsupportedLabel);
        check(classified == unsupported && !JsonSerializer.Serialize(classified).Contains(unsupportedLabel, StringComparison.Ordinal),
            "An arbitrary string with a recognized prefix is rejected without carrying input into the result");
    }
}
