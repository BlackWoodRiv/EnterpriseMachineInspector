namespace EMI.Application.Analysis;

public enum ConnectionFieldKind
{
    EmbeddedSource, ServerReference, PortOption, DatabaseReference, EncryptionOption, TimeoutOption, DriverReference
}

public enum ConnectionMetadataCoverage { NotCollected, AccessDenied, Observed }

public enum RedactedConnectionMetadataStatus
{
    Absent, Unsupported, Malformed, NotCollected, AccessDenied, Incomplete, Observed
}

public sealed record RedactedConnectionMetadata(RedactedConnectionMetadataStatus Status,
    ConnectionMetadataProfile? Profile = null);

public sealed record ConnectionMetadataProfile(
    DatabaseProviderFamily Provider, ConnectionMetadataCoverage Coverage,
    IReadOnlyList<ConnectionFieldKind> ObservedKinds, int OutOfScopeKindCount);

/// <summary>Classifies presence-only typed provider metadata without connection strings or field values.</summary>
public static class ConnectionMetadataShape
{
    public const int MaxInputFields = 64;
    public const int MaxRedactedFieldLength = 64;

    /// <summary>
    /// Accepts only a provider invariant and isolated, redacted field names. It returns fixed
    /// metadata kinds and never keeps provider labels, credential markers, or other input text.
    /// </summary>
    public static RedactedConnectionMetadata NormalizeRedactedFields(string? providerInvariant,
        ConnectionMetadataCoverage coverage, IReadOnlyList<string?> redactedFieldNames)
    {
        ArgumentNullException.ThrowIfNull(redactedFieldNames);
        if (!Enum.IsDefined(coverage) || redactedFieldNames.Count > MaxInputFields ||
            (coverage != ConnectionMetadataCoverage.Observed && redactedFieldNames.Count > 0) ||
            (providerInvariant is not null && !ValidInvariant(providerInvariant)))
            return new(RedactedConnectionMetadataStatus.Malformed);

        var classification = DatabaseProviderCatalog.Classify(providerInvariant);
        if (coverage != ConnectionMetadataCoverage.Observed)
        {
            var profile = classification.Family is { } family ? Summarize(family, coverage, []) : null;
            return new(coverage == ConnectionMetadataCoverage.AccessDenied
                ? RedactedConnectionMetadataStatus.AccessDenied : RedactedConnectionMetadataStatus.NotCollected, profile);
        }

        var recognized = new List<ConnectionFieldKind>();
        foreach (string? label in redactedFieldNames)
        {
            if (label is not { Length: > 0 and <= MaxRedactedFieldLength } ||
                !label.Any(char.IsAsciiLetter) ||
                !label.All(character => char.IsAsciiLetterOrDigit(character) || character is ' ' or '_' or '-'))
                return new(RedactedConnectionMetadataStatus.Malformed);

            if (classification.Family is { } family &&
                ClassifyField(family, label.Trim(' ').ToUpperInvariant()) is { } field)
                recognized.Add(field);
        }

        if (classification.Family is not { } provider)
            return new(classification.Status == DatabaseProviderStatus.Unsupported
                ? RedactedConnectionMetadataStatus.Unsupported
                : redactedFieldNames.Count == 0 ? RedactedConnectionMetadataStatus.Absent : RedactedConnectionMetadataStatus.Incomplete);

        var summary = Summarize(provider, coverage, recognized);
        var reference = provider switch
        {
            DatabaseProviderFamily.Sqlite => ConnectionFieldKind.EmbeddedSource,
            DatabaseProviderFamily.GenericOdbc or DatabaseProviderFamily.GenericOleDb => ConnectionFieldKind.DriverReference,
            _ => ConnectionFieldKind.ServerReference
        };
        return new(summary.ObservedKinds.Contains(reference) ? RedactedConnectionMetadataStatus.Observed :
            RedactedConnectionMetadataStatus.Incomplete, summary);
    }

    private static bool ValidInvariant(string invariant) =>
        invariant.Length <= DatabaseProviderCatalog.MaxInvariantLength &&
        (string.IsNullOrWhiteSpace(invariant) || invariant.Split('.').All(part => part.Length > 0 &&
            char.IsAsciiLetterOrDigit(part[0]) &&
            part.All(character => char.IsAsciiLetterOrDigit(character) || character is '_' or '-')));

    private static ConnectionFieldKind? ClassifyField(DatabaseProviderFamily provider, string label)
    {
        if (label is "TIMEOUT" or "CONNECT TIMEOUT" or "CONNECTION TIMEOUT" or "COMMAND TIMEOUT" or "DEFAULT TIMEOUT")
            return ConnectionFieldKind.TimeoutOption;
        if (provider == DatabaseProviderFamily.Sqlite)
            return label is "DATA SOURCE" or "DATASOURCE" or "FILENAME" ? ConnectionFieldKind.EmbeddedSource : null;
        if (provider == DatabaseProviderFamily.GenericOdbc)
            return label == "DRIVER" ? ConnectionFieldKind.DriverReference : null;
        if (provider == DatabaseProviderFamily.GenericOleDb)
            return label == "PROVIDER" ? ConnectionFieldKind.DriverReference : null;

        return (provider, label) switch
        {
            (DatabaseProviderFamily.SqlServer, "DATA SOURCE" or "SERVER" or "ADDRESS" or "ADDR" or "NETWORK ADDRESS") or
            (DatabaseProviderFamily.Oracle, "DATA SOURCE") or
            (DatabaseProviderFamily.PostgreSqlProtocol or DatabaseProviderFamily.MySqlProtocol or
                DatabaseProviderFamily.MongoDbProtocol or DatabaseProviderFamily.RedisProtocol, "HOST" or "SERVER") or
            (DatabaseProviderFamily.Firebird, "DATA SOURCE" or "DATASOURCE") => ConnectionFieldKind.ServerReference,
            (DatabaseProviderFamily.PostgreSqlProtocol or DatabaseProviderFamily.MySqlProtocol or
                DatabaseProviderFamily.Firebird or DatabaseProviderFamily.MongoDbProtocol or
                DatabaseProviderFamily.RedisProtocol, "PORT") => ConnectionFieldKind.PortOption,
            (not DatabaseProviderFamily.Oracle, "DATABASE") or
            (DatabaseProviderFamily.SqlServer, "INITIAL CATALOG") => ConnectionFieldKind.DatabaseReference,
            (DatabaseProviderFamily.SqlServer, "ENCRYPT") or
            (DatabaseProviderFamily.PostgreSqlProtocol or DatabaseProviderFamily.MySqlProtocol, "SSL MODE" or "SSLMODE") or
            (DatabaseProviderFamily.MongoDbProtocol or DatabaseProviderFamily.RedisProtocol, "TLS" or "SSL") =>
                ConnectionFieldKind.EncryptionOption,
            _ => null
        };
    }

    /// <summary>
    /// Accepts only independently supplied field kinds. Presence does not imply a value, a valid
    /// configuration, encryption, connectivity or deployment. Unsupported shapes stay visible
    /// as a count and no host, path, database, credential or driver value can enter the contract.
    /// </summary>
    public static ConnectionMetadataProfile Summarize(DatabaseProviderFamily provider,
        ConnectionMetadataCoverage coverage, IEnumerable<ConnectionFieldKind> fieldKinds)
    {
        ArgumentNullException.ThrowIfNull(fieldKinds);
        if (!Enum.IsDefined(provider) || !Enum.IsDefined(coverage))
            throw new ArgumentException("Expected a recognized provider scope and evidence state.");

        var accepted = new SortedSet<ConnectionFieldKind>();
        var outOfScope = new HashSet<ConnectionFieldKind>();
        int count = 0;
        foreach (var field in fieldKinds)
        {
            if (++count > MaxInputFields || coverage != ConnectionMetadataCoverage.Observed || !Enum.IsDefined(field))
                throw new ArgumentException("Expected bounded typed metadata in an observed scope.", nameof(fieldKinds));
            if (Supports(provider, field))
                accepted.Add(field);
            else
                outOfScope.Add(field);
        }
        return new(provider, coverage, Array.AsReadOnly(accepted.ToArray()), outOfScope.Count);
    }

    private static bool Supports(DatabaseProviderFamily provider, ConnectionFieldKind field) => provider switch
    {
        DatabaseProviderFamily.Sqlite => field is ConnectionFieldKind.EmbeddedSource or ConnectionFieldKind.TimeoutOption,
        DatabaseProviderFamily.GenericOdbc or DatabaseProviderFamily.GenericOleDb =>
            field is ConnectionFieldKind.DriverReference or ConnectionFieldKind.TimeoutOption,
        _ => field is ConnectionFieldKind.ServerReference or ConnectionFieldKind.PortOption or
            ConnectionFieldKind.DatabaseReference or ConnectionFieldKind.EncryptionOption or ConnectionFieldKind.TimeoutOption
    };
}
