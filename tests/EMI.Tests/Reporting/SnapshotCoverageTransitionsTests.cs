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

        var asymmetric = SnapshotCoverageTransitions.TrySummarize(
            [Run("01", RunStatus.Skipped), Run("02", RunStatus.Failed), Run("03", RunStatus.Partial)],
            [Run("03", RunStatus.Failed), Run("04", RunStatus.AccessDenied)]);
        using var omissions = JsonDocument.Parse(JsonSerializer.Serialize(asymmetric));
        check(omissions.RootElement.GetProperty("OmittedFromBaseline").GetInt32() == 1 &&
            omissions.RootElement.GetProperty("OmittedFromCurrent").GetInt32() == 2 &&
            !omissions.RootElement.GetRawText().Contains(sentinel, StringComparison.Ordinal),
            "Input-side omission counts exclude modules absent on both sides and contain no source evidence");
        check(SnapshotCoverageTransitions.TrySummarize([], []) is { OmittedFromBaseline: 0, OmittedFromCurrent: 0 },
            "Two empty inputs supply no one-sided omissions");

        var duplicate = Run("01", RunStatus.Success);
        check(SnapshotCoverageTransitions.TrySummarize([duplicate, duplicate], current) is null &&
            SnapshotCoverageTransitions.TrySummarize(baseline, [duplicate, duplicate]) is null,
            "Coverage transitions: duplicate IDs reject both-side analysis");
        check(new[] { "00", "41", "01\r", "０２", "0a" }.All(id =>
            SnapshotCoverageTransitions.TrySummarize([Run(id, RunStatus.Success)], current) is null) &&
            SnapshotCoverageTransitions.TrySummarize(baseline, [Run("01", (RunStatus)100)]) is null &&
            SnapshotCoverageTransitions.TrySummarize([duplicate with { Result = null! }], current) is null,
            "Coverage transitions: malformed IDs, statuses and results fail closed");

        var byModule = SnapshotCoverageTransitions.TryDescribeByModule(baseline, current);
        check(byModule is { Count: 7 } && byModule.Select(row => row.ModuleId).SequenceEqual(
                ["01", "02", "03", "04", "05", "06", "07"]) &&
            byModule[0].Signal == ModuleCoverageSignal.LostSuccess &&
            byModule[1].Signal == ModuleCoverageSignal.ChangedIncompleteStatus &&
            byModule[2] is { Signal: ModuleCoverageSignal.BaselineOnly, Current: null } &&
            byModule[3] is { Signal: ModuleCoverageSignal.CurrentOnly, Baseline: null } &&
            byModule[4].Signal == ModuleCoverageSignal.SameIncompleteStatus &&
            !JsonSerializer.Serialize(byModule).Contains(sentinel, StringComparison.Ordinal),
            "Module signals distinguish omissions and coverage loss without returning fields or identities");
        check(SnapshotCoverageTransitions.TryDescribeByModule([Run("01", RunStatus.Success), Run("02", RunStatus.Partial)],
                [Run("01", RunStatus.Success), Run("02", RunStatus.Success)])?.Select(row => row.Signal)
                .SequenceEqual([ModuleCoverageSignal.SuccessOnBoth, ModuleCoverageSignal.GainedSuccess]) == true &&
            SnapshotCoverageTransitions.TryDescribeByModule([duplicate, duplicate], current) is null,
            "Success signals and malformed input don't bypass existing stable-field comparison gates");

        var catalog = Enumerable.Range(1, 40)
            .Select(number => Run(number.ToString("D2", CultureInfo.InvariantCulture), RunStatus.Success)).ToArray();
        check(SnapshotCoverageTransitions.TrySummarize(catalog, catalog) is
            { ComparedModules: 40, Counts: [{ Baseline: RunStatus.Success, Current: RunStatus.Success, Count: 40 }] } &&
            SnapshotCoverageTransitions.TrySummarize(catalog, [.. catalog, duplicate]) is null,
            "Coverage transitions: accept all 40 valid modules and enforce the per-input bounds");
    }
}
