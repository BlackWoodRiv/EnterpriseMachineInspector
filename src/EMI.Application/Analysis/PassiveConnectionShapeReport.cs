using System.Data.Common;
using EMI.Domain;

namespace EMI.Application.Analysis;

public enum PassiveConnectionSyntax { KeywordPairs, UriReference }

/// <summary>Reports only allowlisted field presence from one explicitly scoped string snapshot. Never connects.</summary>
public static class PassiveConnectionShapeReport
{
    private const int MaximumCharacters = 4096;

    public static Collection Project(bool approvedOfflineScope, string? approvedProviderInvariant,
        ConnectionMetadataCoverage coverage, PassiveConnectionSyntax syntax, string? text, DateTimeOffset evidenceAt)
    {
        if (evidenceAt == default)
            throw new ArgumentOutOfRangeException(nameof(evidenceAt));
        const string guidance = "Passive field presence only. No raw fields, endpoint values, credentials or connectivity are exported.";
        if (!approvedOfflineScope)
            return new(RunStatus.Skipped, guidance, [], "ConnectionMetadataNotApproved");

        const string entity = "database.connectionShape";
        const string source = "Scoped passive provider syntax";
        var at = evidenceAt.ToUniversalTime();
        var provider = DatabaseProviderCatalog.Classify(approvedProviderInvariant);
        if (!Enum.IsDefined(coverage) || !Enum.IsDefined(syntax) ||
            coverage != ConnectionMetadataCoverage.Observed && text is not null)
            return Status(RedactedConnectionMetadataStatus.Malformed);
        if (coverage != ConnectionMetadataCoverage.Observed)
            return Status(coverage == ConnectionMetadataCoverage.AccessDenied
                ? RedactedConnectionMetadataStatus.AccessDenied : RedactedConnectionMetadataStatus.NotCollected);
        if (text is null || text.Length > MaximumCharacters || text.Any(char.IsControl))
            return Status(RedactedConnectionMetadataStatus.Malformed);
        if (string.IsNullOrWhiteSpace(text))
            return Status(RedactedConnectionMetadataStatus.Absent);
        if (provider.Family is not { } family)
            return Status(RedactedConnectionMetadataStatus.Unsupported);

        IReadOnlyList<string?>? markerKeys = syntax switch
        {
            PassiveConnectionSyntax.KeywordPairs => ReadKeywordKeys(text, family),
            _ => ReadUriKeys(text, family)
        };
        if (markerKeys is null)
            return Status(RedactedConnectionMetadataStatus.Malformed);
        var normalized = ConnectionMetadataShape.NormalizeRedactedFields(approvedProviderInvariant, coverage, markerKeys);
        var rows = new List<Observation> { Field("sourceCoverage", normalized.Status.ToString()) };
        if (normalized.Profile is { } profile)
        {
            rows.Add(Field("providerFamily", profile.Provider.ToString()));
            foreach (var kind in profile.ObservedKinds)
                rows.Add(Field("present." + kind, true));
        }

        return new(normalized.Status == RedactedConnectionMetadataStatus.Observed ? RunStatus.Success : RunStatus.Partial,
            guidance, rows.AsReadOnly());

        Collection Status(RedactedConnectionMetadataStatus status) =>
            new(RunStatus.Partial, guidance, [Field("sourceCoverage", status.ToString())]);

        Observation Field(string field, object value) =>
            new(entity, field, value, source, at, EvidenceType: "Inferred", Classification: DataClassification.Restricted);
    }

    private static IReadOnlyList<string?>? ReadKeywordKeys(string text, DatabaseProviderFamily family)
    {
        var builder = new DbConnectionStringBuilder(useOdbcRules: family == DatabaseProviderFamily.GenericOdbc);
        try
        {
            builder.ConnectionString = text;
            return builder.Keys.Count > ConnectionMetadataShape.MaxInputFields
                ? null : builder.Keys.Cast<string>().ToArray();
        }
        catch (ArgumentException)
        {
            return null;
        }
        finally
        {
            builder.Clear();
        }
    }

    private static IReadOnlyList<string?>? ReadUriKeys(string text, DatabaseProviderFamily family)
    {
        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri) || uri.IsFile ||
            string.IsNullOrWhiteSpace(uri.Host) || !string.IsNullOrEmpty(uri.Fragment))
            return null;

        bool matches = (family, uri.Scheme) switch
        {
            (DatabaseProviderFamily.PostgreSqlProtocol, "postgres" or "postgresql") or
            (DatabaseProviderFamily.MySqlProtocol, "mysql") or
            (DatabaseProviderFamily.MongoDbProtocol, "mongodb" or "mongodb+srv") or
            (DatabaseProviderFamily.RedisProtocol, "redis" or "rediss") => true,
            _ => false
        };
        if (!matches)
            return null;

        var markers = new List<string?> { "Host" };
        if (uri.Port >= 0)
            markers.Add("Port");
        if (uri.AbsolutePath.Length > 1)
            markers.Add("Database");
        if (uri.Scheme == "rediss")
            markers.Add("Tls");

        // Match only literal approved query option names; ignore all values and credential keys.
        foreach (var option in uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int delimiter = option.IndexOf('=');
            if (delimiter <= 0)
                return null;
            string key = option[..delimiter];
            if (key.Equals("sslmode", StringComparison.OrdinalIgnoreCase))
                markers.Add("SslMode");
            else if (key.Equals("tls", StringComparison.OrdinalIgnoreCase))
                markers.Add("Tls");
            else if (key.Equals("connectTimeout", StringComparison.OrdinalIgnoreCase))
                markers.Add("Connect Timeout");
            if (markers.Count > ConnectionMetadataShape.MaxInputFields)
                return null;
        }
        return markers;
    }
}
