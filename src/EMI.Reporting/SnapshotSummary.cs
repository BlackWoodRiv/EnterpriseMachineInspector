using System.Text.Json;
using System.Text.Json.Serialization;
using EMI.Domain;

namespace EMI.Reporting;

internal static class SnapshotSummary
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        AllowDuplicateProperties = false,
        MaxDepth = 16,
        PropertyNameCaseInsensitive = false,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true,
        Converters = { new JsonStringEnumConverter(allowIntegerValues: false) }
    };

    internal const string LegacySchema = "0.1.0";
    internal const string ComparisonSchema = "0.1.1";

    private static readonly JsonSerializerOptions LegacyComparisonJson = ComparisonOptions(LegacySchema);
    private static readonly JsonSerializerOptions CurrentComparisonJson = ComparisonOptions(ComparisonSchema);

    private static JsonSerializerOptions ComparisonOptions(string schema)
    {
        var options = new JsonSerializerOptions(Json)
        {
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
        };
        options.Converters.Add(new ComparisonTimestamp(schema == ComparisonSchema));
        return options;
    }

    internal static ScanReport? Read(ReadOnlySpan<byte> summary, string? comparisonSchema = null)
    {
        try
        {
            var options = comparisonSchema switch
            {
                LegacySchema => LegacyComparisonJson,
                ComparisonSchema => CurrentComparisonJson,
                _ => Json
            };
            var report = JsonSerializer.Deserialize<ScanReport>(summary, options);
            return report is not null && IsUsable(report) ? report : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private sealed class ComparisonTimestamp(bool requireUtc) : JsonConverter<DateTimeOffset>
    {
        public override DateTimeOffset Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            if (reader.TokenType != JsonTokenType.String || !reader.TryGetDateTimeOffset(out var value) ||
                reader.GetString() is not { Length: >= 20 } text ||
                text[16] != ':' || (!text.EndsWith('Z') && text[^6] is not ('+' or '-')) ||
                (text[19] == '.' && text.Length > (text.EndsWith('Z') ? 28 : 33)) ||
                (requireUtc && (value.Offset != TimeSpan.Zero || text.EndsWith("-00:00", StringComparison.Ordinal))))
                throw new JsonException("Comparison timestamps require an explicit offset and the target schema requires UTC.");

            return value.ToUniversalTime();
        }

        public override void Write(Utf8JsonWriter writer, DateTimeOffset value, JsonSerializerOptions options) =>
            writer.WriteStringValue(value.ToUniversalTime());
    }

    private static bool IsUsable(ScanReport report) =>
        !string.IsNullOrWhiteSpace(report.SchemaVersion) &&
        !string.IsNullOrWhiteSpace(report.MachineId) &&
        !string.IsNullOrWhiteSpace(report.Profile) &&
        report.ScanId != Guid.Empty &&
        report.Runs.All(run => run is not null && run.RunId != Guid.Empty &&
            !string.IsNullOrWhiteSpace(run.Collector.Id) &&
            run.Result.Observations.All(IsUsable));

    private static bool IsUsable(Observation observation) =>
        observation is not null &&
        !string.IsNullOrWhiteSpace(observation.Entity) &&
        !string.IsNullOrWhiteSpace(observation.Field) &&
        observation.Value is null or JsonElement
        {
            ValueKind: JsonValueKind.String or JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False
        };
}
