using System.Globalization;
using System.Text.Json;
using EMI.Domain;
using EMI.Reporting;

internal static class SnapshotCoverageTransitionsTests
{
    internal static void Run(Action<bool, string> check)
    {
        const string sentinel = "PRIVATE_COVERAGE_TRANSITION_MARKER";
        var time = DateTimeOffset.UnixEpoch;
        CollectorRun Run(string id, RunStatus status) => new(Guid.Empty, new(id, sentinel), time, time, 0,
            new(status, sentinel, [new(sentinel, sentinel, sentinel, sentinel, time)]));

        CollectorRun[] baseline =
        [
            Run("01", RunStatus.Success), Run("02", RunStatus.Failed), Run("03", RunStatus.NotSupported),
            Run("05", RunStatus.Partial), Run("06", RunStatus.Success), Run("07", RunStatus.Skipped)
        ];
        CollectorRun[] current =
        [
            Run("07", RunStatus.Cancelled), Run("06", RunStatus.Partial), Run("05", RunStatus.Partial),
            Run("04", RunStatus.Failed), Run("02", RunStatus.NotSupported), Run("01", RunStatus.Partial)
        ];

        var actual = SnapshotCoverageTransitions.TrySummarize(baseline, current);
        check(actual is { ComparedModules: 5, BaselineOnly: 1, CurrentOnly: 1 } &&
            actual.Counts.SequenceEqual(new SnapshotCoverageTransitionCount[]
            {
                new(null, RunStatus.Failed, 1),
                new(RunStatus.Success, RunStatus.Partial, 2),
                new(RunStatus.Partial, RunStatus.Partial, 1),
                new(RunStatus.Skipped, RunStatus.Cancelled, 1),
                new(RunStatus.NotSupported, null, 1),
                new(RunStatus.Failed, RunStatus.NotSupported, 1)
            }), "Coverage transitions: exact matrix and totals distinguish omitted, skipped, unsupported and failed");
        var reordered = SnapshotCoverageTransitions.TrySummarize([.. baseline.Reverse()], [.. current.Reverse()]);
        check(reordered?.Counts.SequenceEqual(actual!.Counts) == true,
            "Coverage transitions: input run order does not affect output");
        using var rendered = JsonDocument.Parse(JsonSerializer.Serialize(actual));
        check(!rendered.RootElement.GetRawText().Contains(sentinel) &&
            rendered.RootElement.GetProperty("Counts").EnumerateArray().All(
                row => row.EnumerateObject().Select(property => property.Name)
                    .SequenceEqual(new[] { "Baseline", "Current", "Count" })),
            "Coverage transitions: output cannot contain module identities or observation values");

        check(SnapshotCoverageTransitions.TrySummarize([], []) is
            { ComparedModules: 0, BaselineOnly: 0, CurrentOnly: 0, Counts.Count: 0 } &&
            SnapshotCoverageTransitions.TrySummarize([], [Run("04", RunStatus.AccessDenied)]) is
            { ComparedModules: 0, BaselineOnly: 0, CurrentOnly: 1, Counts: [{ Baseline: null, Current: RunStatus.AccessDenied }] },
            "Coverage transitions: empty inputs or one-sided denial never invent complete coverage");

        var duplicate = Run("01", RunStatus.Success);
        check(SnapshotCoverageTransitions.TrySummarize([duplicate, duplicate], current) is null &&
            SnapshotCoverageTransitions.TrySummarize(baseline, [duplicate, duplicate]) is null,
            "Coverage transitions: duplicate IDs reject both-side analysis");
        check(new[] { "00", "41", "01\r", "０２", "0a" }.All(id =>
            SnapshotCoverageTransitions.TrySummarize([Run(id, RunStatus.Success)], current) is null) &&
            SnapshotCoverageTransitions.TrySummarize(baseline, [Run("01", (RunStatus)100)]) is null &&
            SnapshotCoverageTransitions.TrySummarize([duplicate with { Result = null! }], current) is null,
            "Coverage transitions: malformed IDs, statuses and results fail closed");

        var catalog = Enumerable.Range(1, 40)
            .Select(number => Run(number.ToString("D2", CultureInfo.InvariantCulture), RunStatus.Success)).ToArray();
        check(SnapshotCoverageTransitions.TrySummarize(catalog, catalog) is
            { ComparedModules: 40, Counts: [{ Baseline: RunStatus.Success, Current: RunStatus.Success, Count: 40 }] } &&
            SnapshotCoverageTransitions.TrySummarize(catalog, [.. catalog, duplicate]) is null,
            "Coverage transitions: accept all 40 valid modules and enforce the per-input bounds");
    }
}
