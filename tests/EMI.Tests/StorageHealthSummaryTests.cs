using System.Text.Json;
using EMI.Application.Analysis;
using EMI.Domain;

internal static class StorageHealthSummaryTests
{
    public static void Run(Action<bool, string> check)
    {
        var timestamp = new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero);

        Observation ByteCount(string entity, string field, long bytes) =>
            new(entity, field, bytes, "System.IO.DriveInfo", timestamp, "bytes");

        StorageHealthCounts Summarize(params Observation[] evidence) =>
            StorageHealthSummary.Summarize(evidence, warningPercent: 20, criticalPercent: 10);

        Observation[] mixed =
        [
            ByteCount("LabHealthy", "capacity", 100), ByteCount("LABHEALTHY", "free", 30),
            ByteCount("LabWarning", "capacity", 100), ByteCount("LabWarning", "free", 20),
            ByteCount("LabCritical", "capacity", 100), ByteCount("LabCritical", "free", 10),
            ByteCount("LabUnknown", "capacity", 100),
            ByteCount("LabInvalid", "capacity", 100), ByteCount("LabInvalid", "free", 50),
            ByteCount("LabInvalid", "free", 50)
        ];
        check(Summarize(mixed) == new StorageHealthCounts(1, 1, 1, 1, 1),
            "Storage summary classifies each explicitly observed volume once, including case aliases");
        check(Summarize(mixed.Reverse().ToArray()) == Summarize(mixed),
            "Storage health counts do not depend on observation order");

        using var json = JsonDocument.Parse(JsonSerializer.Serialize(Summarize(mixed)));
        check(json.RootElement.EnumerateObject().Select(property => property.Name).Order()
                .SequenceEqual(new[] { "Critical", "Healthy", "Invalid", "Unknown", "Warning" })
            && !json.RootElement.GetRawText().Contains("Lab", StringComparison.Ordinal),
            "Storage summary JSON includes only five counts and never a volume identifier");

        check(Summarize(ByteCount("IgnoredUsed", "used", 4),
            ByteCount("IgnoredAlias", "availableToCaller", 4),
            ByteCount("IgnoredInference", "capacity", 100) with { EvidenceType = "Inferred" }) == default,
            "Unrelated or inferred-only evidence does not establish a volume");
        check(Summarize(ByteCount("Fixture", "capacity", 100),
            ByteCount("Fixture", "free", 30) with { EvidenceType = "Inferred" }).Invalid == 1,
            "An inferred member cannot complete a partly measured volume");
        check(Summarize(ByteCount("Fixture", "capacity", 100) with { Value = null, ValueStatus = "NotAccessible" })
            == new StorageHealthCounts(0, 0, 0, 1, 0),
            "A known volume with inaccessible evidence contributes an unknown count");
        check(Summarize(ByteCount(" ", "capacity", 100)) == new StorageHealthCounts(0, 0, 0, 0, 1),
            "A blank identity invalidates the summary rather than becoming an anonymous volume");
        check(Summarize(Enumerable.Range(0, 256).Select(i => ByteCount($"Synthetic-{i}", "capacity", 100)).ToArray())
                == new StorageHealthCounts(0, 0, 0, 256, 0)
            && Summarize(Enumerable.Range(0, 257).Select(i => ByteCount($"Synthetic-{i}", "capacity", 100)).ToArray())
                == new StorageHealthCounts(0, 0, 0, 0, 1),
            "Entity limit rejects the whole summary without reporting partial counts");
        check(Summarize(Enumerable.Repeat(ByteCount("Fixture", "used", 5), 4096).ToArray()) == default
            && Summarize(Enumerable.Repeat(ByteCount("Fixture", "used", 5), 4097).ToArray())
                == new StorageHealthCounts(0, 0, 0, 0, 1),
            "The observation limit applies before classification");
    }
}
