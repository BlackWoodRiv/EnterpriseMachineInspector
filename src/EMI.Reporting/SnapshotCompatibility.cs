using EMI.Domain;

namespace EMI.Reporting;

public enum SnapshotCompatibilityResult
{
    Eligible,
    UnsupportedSchema,
    MachineIdMismatch,
    MachineIdentityUnconfirmed,
    PlannedScopeMismatch,
    InvalidModulePlan
}

public static class SnapshotCompatibility
{
    // Comparison support advances separately from report integrity validation.
    private const string ComparableSchema = "0.1.0";

    /// <summary>
    /// Checks prerequisites for comparing already validated snapshots. Machine IDs
    /// alone can collide. The caller must independently confirm machine identity.
    /// Eligibility only establishes matching plans, not equivalent observed coverage.
    /// </summary>
    public static SnapshotCompatibilityResult Check(
        ScanReport baseline, ScanReport current, bool sameMachineConfirmed)
    {
        if (baseline.SchemaVersion != ComparableSchema || current.SchemaVersion != ComparableSchema)
            return SnapshotCompatibilityResult.UnsupportedSchema;
        if (string.IsNullOrWhiteSpace(baseline.MachineId) || baseline.MachineId != current.MachineId)
            return SnapshotCompatibilityResult.MachineIdMismatch;
        if (!sameMachineConfirmed)
            return SnapshotCompatibilityResult.MachineIdentityUnconfirmed;

        var baselineModules = ModuleIds(baseline);
        var currentModules = ModuleIds(current);
        if (!IsValidPlan(baseline, baselineModules) || !IsValidPlan(current, currentModules))
            return SnapshotCompatibilityResult.InvalidModulePlan;
        if (baseline.Profile != current.Profile || !baselineModules.SetEquals(currentModules))
            return SnapshotCompatibilityResult.PlannedScopeMismatch;

        return SnapshotCompatibilityResult.Eligible;
    }

    private static HashSet<string> ModuleIds(ScanReport report) =>
        report.Runs.Select(run => run.Collector.Id).ToHashSet(StringComparer.Ordinal);

    private static bool IsValidPlan(ScanReport report, HashSet<string> moduleIds) =>
        !string.IsNullOrWhiteSpace(report.Profile) &&
        moduleIds.Count > 0 &&
        moduleIds.Count == report.Runs.Count &&
        !moduleIds.Any(string.IsNullOrWhiteSpace);
}
