using EMI.Application.Analysis;
using EMI.Domain;

internal static class ReportCoverageReadinessTests
{
    public static void Run(Action<bool, string> check)
    {
        var success = Evaluate(RunStatus.Success, ["02", "03"], ["03", "02"],
            Run("03", RunStatus.Success), Run("02", RunStatus.Success));
        check(success.Outcome == CoverageRuleOutcome.Pass &&
              success.Modules.Select(m => m.ModuleId).SequenceEqual(["02", "03"]) &&
              success.Modules.All(m => m.State == ReportModuleReadinessState.Evaluated),
            "Readiness accepts deterministic selected successful coverage");

        var subset = Evaluate(RunStatus.Partial, ["02", "03"], ["02"],
            Run("02", RunStatus.Success), Run("03", RunStatus.AccessDenied));
        check(subset.Outcome == CoverageRuleOutcome.Pass && subset.Modules.Count == 1,
            "Coherent partial report can verify just its explicitly assessed successful subset");

        var partial = Evaluate(RunStatus.Partial, ["02", "03", "04"], ["02", "03", "04", "05"],
            Run("02", RunStatus.Success), Run("03", RunStatus.Partial));
        check(partial.Outcome == CoverageRuleOutcome.Unknown &&
              partial.Modules[1].Reason == ModuleCoverageReason.Partial &&
              partial.Modules[2].Reason == ModuleCoverageReason.Missing &&
              partial.Modules[3].State == ReportModuleReadinessState.NotSelected && partial.Modules[3].Reason is null,
            "Readiness distinguishes partial, selected missing and not selected evidence");

        var scopeMismatch = Evaluate(RunStatus.Success, ["02"], ["02", "03"],
            Run("02", RunStatus.Success), Run("03", RunStatus.Success));
        check(scopeMismatch.Outcome == CoverageRuleOutcome.Unknown &&
              scopeMismatch.Modules[0].State == ReportModuleReadinessState.ContradictoryReport &&
              scopeMismatch.Modules[1].State == ReportModuleReadinessState.NotSelected,
            "Out-of-plan evidence cannot count or make inconsistent report state ready");

        var duplicate = Evaluate(RunStatus.Partial, ["02"], ["02"],
            Run("02", RunStatus.Success), Run("02", RunStatus.Failed));
        check(duplicate.Outcome == CoverageRuleOutcome.Unknown &&
              duplicate.Modules[0].Reason == ModuleCoverageReason.DuplicateEvidence,
            "Duplicate contradictory evidence cannot establish readiness");

        var original = Run("02", RunStatus.Success);
        var sameRunId = Evaluate(RunStatus.Success, ["02", "03"], ["02", "03"],
            original, Run("03", RunStatus.Success) with { RunId = original.RunId });
        check(sameRunId.Outcome == CoverageRuleOutcome.Unknown &&
              sameRunId.Modules.All(m => m.State == ReportModuleReadinessState.ContradictoryReport),
            "Repeated run identity across modules cannot establish readiness");

        var incoherentSuccess = Evaluate(RunStatus.Success, ["02", "03"], ["02", "03"],
            Run("02", RunStatus.Success), Run("03", RunStatus.Failed));
        check(incoherentSuccess.Outcome == CoverageRuleOutcome.Unknown &&
              incoherentSuccess.Modules[1].State == ReportModuleReadinessState.ContradictoryReport,
            "Success status cannot override conflicting normalized run evidence");

        var definitiveFailure = Evaluate(RunStatus.Partial, ["02", "03"], ["02", "03"],
            Run("02", RunStatus.Skipped));
        check(definitiveFailure.Outcome == CoverageRuleOutcome.Fail &&
              definitiveFailure.Modules[0].Reason == ModuleCoverageReason.Skipped,
            "A coherent definitive skip fails required coverage");

        var cancelled = Evaluate(RunStatus.Cancelled, ["02"], ["02"], Run("02", RunStatus.Success));
        check(cancelled.Outcome == CoverageRuleOutcome.Unknown &&
              cancelled.Modules[0].State == ReportModuleReadinessState.CancelledReport,
            "Cancelled report does not establish readiness");

        var duplicatePlanRejected = false;
        try { Evaluate(RunStatus.Success, ["02", "02"], ["02"], Run("02", RunStatus.Success)); }
        catch (ArgumentException) { duplicatePlanRejected = true; }
        check(duplicatePlanRejected, "Readiness rejects contradictory duplicate plan requirements");
    }

    private static ReportCoverageReadinessResult Evaluate(
        RunStatus status, string[] planned, string[] required, params CollectorRun[] runs) =>
        ReportCoverageReadiness.Evaluate(
            new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "not-emitted", "custom", default, default, status, runs),
            planned.Select(id => new CollectorDescriptor(id, "not-emitted")), required);

    private static CollectorRun Run(string id, RunStatus status) =>
        new(Guid.NewGuid(), new CollectorDescriptor(id, "not-emitted"), default, default, 0,
            new Collection(status, "not-emitted", []));
}
