using EMI.Domain;

namespace EMI.Reporting;

public enum ModuleCoverageComparison
{
    Complete,
    Incomplete,
    CollectorVersionMismatch,
    CoverageMismatch
}

public sealed record ModuleCoveragePair(
    string ModuleId, RunStatus BaselineStatus, RunStatus CurrentStatus, ModuleCoverageComparison Comparison);

public sealed record SnapshotCoverageComparison(
    SnapshotCompatibilityResult Compatibility, IReadOnlyList<ModuleCoveragePair> Modules);

public static class SnapshotModuleCoverage
{
    /// <summary>
    /// Pairs module runs and records whether both claim complete, matching coverage.
    /// Entity and source matching must still be established before inferring removal.
    /// </summary>
    public static SnapshotCoverageComparison Compare(
        ScanReport baseline, ScanReport current, bool sameMachineConfirmed)
    {
        var compatibility = SnapshotCompatibility.Check(baseline, current, sameMachineConfirmed);
        if (compatibility != SnapshotCompatibilityResult.Eligible)
            return new(compatibility, []);

        var currentRuns = current.Runs.ToDictionary(run => run.Collector.Id, StringComparer.Ordinal);
        var modules = baseline.Runs.Select(run => CompareRun(run, currentRuns[run.Collector.Id])).ToArray();
        return new(compatibility, modules);
    }

    private static ModuleCoveragePair CompareRun(CollectorRun baseline, CollectorRun current)
    {
        var before = baseline.Result;
        var after = current.Result;
        ModuleCoverageComparison comparison;
        if (!ReportsComplete(before) || !ReportsComplete(after))
            comparison = ModuleCoverageComparison.Incomplete;
        else if (string.IsNullOrWhiteSpace(baseline.Collector.Version) ||
            baseline.Collector.Version != current.Collector.Version)
            comparison = ModuleCoverageComparison.CollectorVersionMismatch;
        else if (string.IsNullOrWhiteSpace(before.Coverage) || before.Coverage != after.Coverage)
            comparison = ModuleCoverageComparison.CoverageMismatch;
        else
            comparison = ModuleCoverageComparison.Complete;

        return new(baseline.Collector.Id, before.Status, after.Status, comparison);
    }

    private static bool ReportsComplete(Collection collection) =>
        collection is { Status: RunStatus.Success, ErrorCode: null };
}
