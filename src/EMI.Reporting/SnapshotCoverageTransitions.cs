using System.Globalization;
using EMI.Domain;

namespace EMI.Reporting;

/// <summary>A null status means the module was omitted on that side, not that it failed.</summary>
public sealed record SnapshotCoverageTransitionCount(RunStatus? Baseline, RunStatus? Current, int Count);

public sealed record SnapshotCoverageTransitionSummary(
    int ComparedModules, int BaselineOnly, int CurrentOnly, IReadOnlyList<SnapshotCoverageTransitionCount> Counts)
{
    /// <summary>Modules recorded only in the current input and omitted from the baseline.</summary>
    public int OmittedFromBaseline => CurrentOnly;

    /// <summary>Modules recorded only in the baseline input and omitted from the current input.</summary>
    public int OmittedFromCurrent => BaselineOnly;
}

public enum ModuleCoverageSignal
{
    BaselineOnly, CurrentOnly, SuccessOnBoth, GainedSuccess, LostSuccess, SameIncompleteStatus, ChangedIncompleteStatus
}

public readonly record struct ModuleCoverageTransition(
    string ModuleId, RunStatus? Baseline, RunStatus? Current, ModuleCoverageSignal Signal);

public static class SnapshotCoverageTransitions
{
    private const int MaximumModules = 40;

    /// <summary>
    /// Tabulates exact execution-status pairs from two sets of supplied catalog runs. A module is compared
    /// if both sides supply a status, even when either is incomplete, unsupported, or failed. One-sided
    /// runs are counted separately without assuming a status on the omitted side. This compares coverage
    /// only, not host identity, schema, integrity, or changes in observed evidence.
    /// </summary>
    /// <returns>Aggregate counts ordered by baseline status and then current status, with omissions first;
    /// null if either input exceeds the catalog bounds or contains malformed or duplicate runs.</returns>
    public static SnapshotCoverageTransitionSummary? TrySummarize(
        IReadOnlyList<CollectorRun> baseline, IReadOnlyList<CollectorRun> current)
    {
        ArgumentNullException.ThrowIfNull(baseline);
        ArgumentNullException.ThrowIfNull(current);
        if (!TryIndex(baseline, out var before) || !TryIndex(current, out var after))
            return null;

        var counts = new Dictionary<(RunStatus? Baseline, RunStatus? Current), int>();
        int compared = 0, baselineOnly = 0, currentOnly = 0;
        for (int i = 0; i < MaximumModules; i++)
        {
            var pair = (Baseline: before[i], Current: after[i]);
            if (pair is (null, null))
                continue;
            if (pair.Baseline is null)
                currentOnly++;
            else if (pair.Current is null)
                baselineOnly++;
            else
                compared++;
            counts[pair] = counts.GetValueOrDefault(pair) + 1;
        }

        var rows = counts.OrderBy(entry => entry.Key.Baseline).ThenBy(entry => entry.Key.Current)
            .Select(entry => new SnapshotCoverageTransitionCount(entry.Key.Baseline, entry.Key.Current, entry.Value))
            .ToArray();
        return new(compared, baselineOnly, currentOnly, Array.AsReadOnly(rows));
    }

    /// <summary>
    /// Explains execution-status changes by catalog module. Success on both sides is only a coverage
    /// signal: verified scope, provenance, collector version and same-machine gates still apply.
    /// </summary>
    public static IReadOnlyList<ModuleCoverageTransition>? TryDescribeByModule(
        IReadOnlyList<CollectorRun> baseline, IReadOnlyList<CollectorRun> current)
    {
        ArgumentNullException.ThrowIfNull(baseline);
        ArgumentNullException.ThrowIfNull(current);
        if (!TryIndex(baseline, out var before) || !TryIndex(current, out var after))
            return null;

        var rows = new List<ModuleCoverageTransition>(MaximumModules);
        for (int i = 0; i < MaximumModules; i++)
        {
            var left = before[i];
            var right = after[i];
            if (left is null && right is null)
                continue;
            var signal = (left, right) switch
            {
                (null, _) => ModuleCoverageSignal.CurrentOnly,
                (_, null) => ModuleCoverageSignal.BaselineOnly,
                (RunStatus.Success, RunStatus.Success) => ModuleCoverageSignal.SuccessOnBoth,
                (_, RunStatus.Success) => ModuleCoverageSignal.GainedSuccess,
                (RunStatus.Success, _) => ModuleCoverageSignal.LostSuccess,
                _ when left == right => ModuleCoverageSignal.SameIncompleteStatus,
                _ => ModuleCoverageSignal.ChangedIncompleteStatus
            };
            rows.Add(new((i + 1).ToString("D2", CultureInfo.InvariantCulture), left, right, signal));
        }
        return rows.AsReadOnly();
    }

    private static bool TryIndex(IReadOnlyList<CollectorRun> runs, out RunStatus?[] statuses)
    {
        statuses = new RunStatus?[MaximumModules];
        if (runs.Count > MaximumModules)
            return false;
        foreach (var run in runs)
        {
            if (run?.Collector?.Id is not { Length: 2 } id || !char.IsAsciiDigit(id[0]) || !char.IsAsciiDigit(id[1]) ||
                run.Result is not { } result || !Enum.IsDefined(result.Status))
                return false;

            int module = (id[0] - '0') * 10 + id[1] - '0';
            if (module is < 1 or > MaximumModules || statuses[module - 1] is not null)
                return false;
            statuses[module - 1] = result.Status;
        }
        return true;
    }
}
