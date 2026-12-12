using EMI.Domain;

namespace EMI.Application.Analysis;

/// <summary>
/// Projects only the ACL checks already performed on a newly created report directory.
/// The caller must invoke this after successful private directory creation and ACL validation.
/// This does not inspect arbitrary paths or assert effective access beyond the checked DACL.
/// </summary>
public static class VerifiedOutputAclReport
{
    private const string Entity = "execution:outputAcl";
    private const string Source = "Private report directory creation and DACL verification";

    public static ScanReport Append(ScanReport report, DateTimeOffset verifiedAt)
    {
        ArgumentNullException.ThrowIfNull(report);
        if (verifiedAt == default || report.Status == RunStatus.Cancelled)
            return report;

        var selected = report.Runs.Where(run => run.Collector.Id == "01").Take(2).ToArray();
        if (selected.Length != 1 || selected[0].Result.Status is not (RunStatus.Success or RunStatus.Partial) ||
            selected[0].Result.Observations.Any(row => row.Entity == Entity))
            return report;

        var at = verifiedAt.ToUniversalTime();
        Observation Fact(string field, object value, string? unit = null) =>
            new(Entity, field, value, Source, at, unit, Classification: DataClassification.Restricted);

        var observations = new Observation[]
        {
            Fact("daclProtected", true),
            Fact("explicitAllowRuleCount", 1, "count"),
            Fact("callerAllowRuleFullControl", true),
            Fact("childContainerInheritance", true),
            Fact("childObjectInheritance", true),
            Fact("inheritancePropagationRestricted", false),
            Fact("destinationReparsePoint", false)
        };

        var target = selected[0];
        var updated = target with
        {
            Result = target.Result with { Observations = [.. target.Result.Observations, .. observations] }
        };
        return report with
        {
            Runs = report.Runs.Select(run => run.RunId == target.RunId && run.Collector.Id == "01" ? updated : run).ToArray(),
            CompletedAtUtc = at > report.CompletedAtUtc ? at : report.CompletedAtUtc
        };
    }
}
