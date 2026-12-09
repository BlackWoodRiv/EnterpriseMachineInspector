namespace EMI.Application.Analysis;

public enum DatabaseProviderStatus { Unspecified, Unsupported, Known }

public enum DatabaseProviderFamily
{
    SqlServer, PostgreSqlProtocol, Sqlite, MySqlProtocol, Oracle, MongoDbProtocol, RedisProtocol,
    Firebird, GenericOdbc, GenericOleDb
}

public readonly record struct DatabaseProviderClassification(
    DatabaseProviderStatus Status, DatabaseProviderFamily? Family);

/// <summary>Classifies explicit normalized provider names, not installed or reachable databases.</summary>
public static class DatabaseProviderCatalog
{
    public const int MaxInvariantLength = 128;

    /// <summary>
    /// Matches a single supplied provider invariant or supported provider-package identifier
    /// using exact ordinal names. No version, adornment, inferred alias, assembly-qualified type
    /// or connection string is recognized. Only a fixed family or protocol is returned.
    /// </summary>
    public static DatabaseProviderClassification Classify(string? invariantName)
    {
        if (invariantName is null)
            return new(DatabaseProviderStatus.Unspecified, null);
        if (invariantName.Length > MaxInvariantLength)
            return new(DatabaseProviderStatus.Unsupported, null);
        if (string.IsNullOrWhiteSpace(invariantName))
            return new(DatabaseProviderStatus.Unspecified, null);

        DatabaseProviderFamily? family = invariantName switch
        {
            "Microsoft.Data.SqlClient" or "System.Data.SqlClient" or "Microsoft.EntityFrameworkCore.SqlServer" =>
                DatabaseProviderFamily.SqlServer,
            "Npgsql" or "Npgsql.EntityFrameworkCore.PostgreSQL" => DatabaseProviderFamily.PostgreSqlProtocol,
            "Microsoft.Data.Sqlite" or "System.Data.SQLite" or "Microsoft.EntityFrameworkCore.Sqlite" =>
                DatabaseProviderFamily.Sqlite,
            "MySqlConnector" or "MySql.Data" or "MySql.Data.MySqlClient" or "Pomelo.EntityFrameworkCore.MySql" =>
                DatabaseProviderFamily.MySqlProtocol,
            "Oracle.ManagedDataAccess" or "Oracle.ManagedDataAccess.Client" or "Oracle.EntityFrameworkCore" =>
                DatabaseProviderFamily.Oracle,
            "MongoDB.Driver" => DatabaseProviderFamily.MongoDbProtocol,
            "StackExchange.Redis" => DatabaseProviderFamily.RedisProtocol,
            "FirebirdSql.Data.FirebirdClient" => DatabaseProviderFamily.Firebird,
            "System.Data.Odbc" => DatabaseProviderFamily.GenericOdbc,
            "System.Data.OleDb" => DatabaseProviderFamily.GenericOleDb,
            _ => null
        };
        return new(family.HasValue ? DatabaseProviderStatus.Known : DatabaseProviderStatus.Unsupported, family);
    }
}
