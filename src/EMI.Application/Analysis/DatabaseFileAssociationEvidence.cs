using System.Text.Json;
using EMI.Domain;

namespace EMI.Application.Analysis;

public enum DatabaseFileProviderHint { Unknown, SqlServer, Sqlite }
public readonly record struct DatabaseFileAssociation(int ApplicationSlot, int FileSlot, DatabaseFileProviderHint DeclaredProvider);
public readonly record struct DatabaseFileAssociationObservation(bool Observed, DatabaseFileProviderHint FileHint);

/// <summary>Relates declared application slots to explicitly approved file slots, without identifiers or engine access.</summary>
public static class DatabaseFileAssociationEvidence
{
    public const int MaximumBytes = 8192;
    public const int MaximumLinks = 64;
    public const int MaximumSlots = 16;

    public static IReadOnlyList<DatabaseFileAssociation> Parse(ReadOnlyMemory<byte> supplied, int fileCount)
    {
        if (supplied.Length > MaximumBytes || fileCount is < 1 or > MaximumSlots)
            throw new FormatException("Invalid association input budget.");
        int start = supplied.Span.StartsWith(new byte[] { 0xef, 0xbb, 0xbf }) ? 3 : 0;
        using var document = JsonDocument.Parse(supplied[start..], new JsonDocumentOptions { MaxDepth = 4 });
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Array || root.GetArrayLength() is < 1 or > MaximumLinks)
            throw new FormatException("Expected a bounded association list.");

        var results = new List<DatabaseFileAssociation>();
        var pairs = new HashSet<(int, int)>();
        foreach (var row in root.EnumerateArray())
        {
            if (row.ValueKind != JsonValueKind.Object)
                throw new FormatException("Expected an object for each association.");
            var keys = new HashSet<string>(StringComparer.Ordinal) { "app", "file", "provider" };
            foreach (var property in row.EnumerateObject())
                if (!keys.Remove(property.Name)) throw new FormatException("Unexpected or duplicate association field.");
            if (keys.Count != 0) throw new FormatException("Incomplete association.");
            int app = Slot(row.GetProperty("app"), MaximumSlots);
            int file = Slot(row.GetProperty("file"), fileCount);
            var providerField = row.GetProperty("provider");
            if (providerField.ValueKind != JsonValueKind.String)
                throw new FormatException("Invalid provider category.");
            var provider = providerField.GetString() switch
            {
                "SqlServer" => DatabaseFileProviderHint.SqlServer,
                "Sqlite" => DatabaseFileProviderHint.Sqlite,
                _ => throw new FormatException("Unsupported provider category.")
            };
            if (!pairs.Add((app, file)))
                throw new FormatException("A repeated app/file pair is ambiguous.");
            results.Add(new(app, file, provider));
        }
        return results.AsReadOnly();

        static int Slot(JsonElement value, int maximum) =>
            value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out int slot) && slot >= 1 && slot <= maximum
                ? slot : throw new FormatException("An association slot is outside the approved scope.");
    }

    public static IReadOnlyList<Observation> Project(IReadOnlyList<DatabaseFileAssociation> links,
        IReadOnlyList<DatabaseFileAssociationObservation> files, DateTimeOffset at)
    {
        if (links.Count is < 1 or > MaximumLinks || files.Count is < 1 or > MaximumSlots)
            throw new ArgumentOutOfRangeException(nameof(links));
        int compatible = 0, incompatible = 0, unknownFormat = 0, unobserved = 0;
        var apps = new HashSet<int>();
        var pairs = new HashSet<(int, int)>();
        foreach (var link in links)
        {
            if (link.ApplicationSlot is < 1 or > MaximumSlots || link.FileSlot < 1 || link.FileSlot > files.Count ||
                !pairs.Add((link.ApplicationSlot, link.FileSlot)) ||
                link.DeclaredProvider is not (DatabaseFileProviderHint.SqlServer or DatabaseFileProviderHint.Sqlite))
                throw new ArgumentException("Expected independent associations to approved slots.", nameof(links));
            apps.Add(link.ApplicationSlot);
            var file = files[link.FileSlot - 1];
            if (!file.Observed) unobserved++;
            else if (!Enum.IsDefined(file.FileHint) || file.FileHint == DatabaseFileProviderHint.Unknown) unknownFormat++;
            else if (file.FileHint == link.DeclaredProvider) compatible++;
            else incompatible++;
        }

        return [
            Row("declaredApplicationCount", apps.Count),
            Row("declaredAssociationCount", links.Count),
            Row("observedFileCompatibleHintCount", compatible),
            Row("observedFileConflictingHintCount", incompatible),
            Row("observedFileUnknownFormatCount", unknownFormat),
            Row("associatedFileNotObservedCount", unobserved)
        ];

        Observation Row(string field, int value) => new("database.declaredFileAssociations", field, value,
            "Operator-declared application/file association and observed file metadata; extension hint only",
            at.ToUniversalTime(), "count", EvidenceType: "Inferred", Classification: DataClassification.Restricted);
    }
}
