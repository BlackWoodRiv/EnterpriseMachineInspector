namespace EMI.Application.Analysis;

public enum ConnectionFieldKind
{
    EmbeddedSource, ServerReference, PortOption, DatabaseReference, EncryptionOption, TimeoutOption, DriverReference
}

public enum ConnectionMetadataCoverage { NotCollected, AccessDenied, Observed }

public sealed record ConnectionMetadataProfile(
    DatabaseProviderFamily Provider, ConnectionMetadataCoverage Coverage,
    IReadOnlyList<ConnectionFieldKind> ObservedKinds, int OutOfScopeKindCount);

/// <summary>Classifies presence-only typed provider metadata without connection strings or field values.</summary>
public static class ConnectionMetadataShape
{
    public const int MaxInputFields = 64;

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
