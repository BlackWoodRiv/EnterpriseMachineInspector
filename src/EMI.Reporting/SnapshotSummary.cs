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

    internal static ScanReport? Read(ReadOnlySpan<byte> summary)
    {
        try
        {
            var report = JsonSerializer.Deserialize<ScanReport>(summary, Json);
            return report is not null && IsUsable(report) ? report : null;
        }
        catch (JsonException)
        {
            return null;
        }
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
