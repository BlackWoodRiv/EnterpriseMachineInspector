using System.Text.Json;
using EMI.Application.Analysis;
using EMI.Domain;

internal static class MemoryHealthSummaryTests
{
    internal static void Run(Action<bool, string> check)
    {
        static Observation Memory(string field, ulong? value) =>
            new("memory", field, value, "GlobalMemoryStatusEx", DateTimeOffset.UnixEpoch, "bytes",
                value.HasValue ? "Present" : "AccessDenied");
        static Observation[] Snapshot(ulong? usable, ulong? available) =>
            [Memory("usablePhysical", usable), Memory("availablePhysical", available)];

        IReadOnlyList<Observation>[] snapshots =
        [
            Snapshot(123456789, 123456789), Snapshot(100, 25), Snapshot(100, 10),
            Snapshot(100, null), Snapshot(100, 101),
        ];
        var summary = MemoryHealthSummary.Summarize(snapshots, 25, 10);
        check(summary == new MemoryHealthSummary(1, 1, 1, 1, 1) &&
            summary is { Supplied: 5, Assessed: 3 },
            "Memory summary: counts inclusive severity, unavailable evidence and invalid evidence");
        check(MemoryHealthSummary.Summarize(snapshots.Reverse().ToArray(), 25, 10) == summary,
            "Memory summary: aggregate does not imply snapshot chronology");
        string json = JsonSerializer.Serialize(summary);
        check(!json.Contains("123456789", StringComparison.Ordinal) &&
            !json.Contains("GlobalMemoryStatusEx", StringComparison.Ordinal) &&
            !json.Contains("Physical", StringComparison.Ordinal),
            "Memory summary: output contains counts, not measurements or observation identifiers");
        check(MemoryHealthSummary.Summarize(
            [[Memory("usablePhysical", 100)], [Memory("availablePhysical", 20)]], 25, 10) ==
            new MemoryHealthSummary(0, 0, 0, 2, 0),
            "Memory summary: incomplete snapshots cannot repair each other");
        check(MemoryHealthSummary.Summarize([], 25, 10) is { Supplied: 0, Assessed: 0 },
            "Memory summary: empty input is no evidence");
        check(MemoryHealthSummary.Summarize(
            [Enumerable.Repeat(Memory("usablePhysical", 100), 4097).ToArray(), Snapshot(100, 80)], 25, 10) ==
            new MemoryHealthSummary(1, 0, 0, 0, 1),
            "Memory summary: over-limit snapshot stays invalid without losing independent evidence");

        bool rejectedLimit = false;
        try
        {
            MemoryHealthSummary.Summarize(
                Enumerable.Repeat<IReadOnlyList<Observation>>([], MemoryHealthSummary.MaximumSnapshots + 1).ToArray(),
                25, 10);
        }
        catch (ArgumentOutOfRangeException)
        {
            rejectedLimit = true;
        }
        check(rejectedLimit, "Memory summary: over-limit snapshot count is rejected");

        bool rejectedThresholds = false;
        try
        {
            MemoryHealthSummary.Summarize([], 10, 10);
        }
        catch (ArgumentException)
        {
            rejectedThresholds = true;
        }
        check(rejectedThresholds, "Memory summary: invalid policy is rejected even on an empty input");
    }
}
