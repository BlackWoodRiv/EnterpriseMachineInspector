using EMI.Application.Analysis;
using EMI.Domain;

internal static class RequiredModuleCoverageRuleTests
{
    public static void Run(Action<bool, string> check)
    {
        var pass = RequiredModuleCoverageRule.Evaluate(["03", "02"],
            [new("03", RunStatus.Success), new("07", RunStatus.Failed), new("02", RunStatus.Success)]);
        check(pass.Outcome == CoverageRuleOutcome.Pass &&
              pass.Modules.SequenceEqual([
                  new("02", CoverageRuleOutcome.Pass, ModuleCoverageReason.Success),
                  new("03", CoverageRuleOutcome.Pass, ModuleCoverageReason.Success)]),
            "Coverage rule passes only required successful modules and omits unrelated IDs");

        var missing = RequiredModuleCoverageRule.Evaluate(["02", "03"], [new("02", RunStatus.Success)]);
        check(missing.Outcome == CoverageRuleOutcome.Unknown &&
              missing.Modules[1] == new RequiredModuleCoverage(
                  "03", CoverageRuleOutcome.Unknown, ModuleCoverageReason.Missing),
            "Coverage rule never infers compliance from a missing module");

        foreach (var (status, reason, outcome) in new[]
        {
            (RunStatus.Partial, ModuleCoverageReason.Partial, CoverageRuleOutcome.Unknown),
            (RunStatus.AccessDenied, ModuleCoverageReason.AccessDenied, CoverageRuleOutcome.Unknown),
            (RunStatus.NotSupported, ModuleCoverageReason.NotSupported, CoverageRuleOutcome.Unknown),
            (RunStatus.Cancelled, ModuleCoverageReason.Cancelled, CoverageRuleOutcome.Unknown),
            (RunStatus.Failed, ModuleCoverageReason.Failed, CoverageRuleOutcome.Fail),
            (RunStatus.Skipped, ModuleCoverageReason.Skipped, CoverageRuleOutcome.Fail)
        })
        {
            var result = RequiredModuleCoverageRule.Evaluate(["03", "02"], [new("03", status)]);
            check(result.Outcome == outcome &&
                  result.Modules[1] == new RequiredModuleCoverage("03", outcome, reason),
                $"Coverage rule distinguishes {status} even alongside missing evidence");
        }

        foreach (var extra in new[] { RunStatus.Success, RunStatus.Failed })
        {
            var result = RequiredModuleCoverageRule.Evaluate(["02"],
                [new("02", RunStatus.Success), new("02", extra)]);
            check(result.Outcome == CoverageRuleOutcome.Unknown &&
                  result.Modules[0].Reason == ModuleCoverageReason.DuplicateEvidence,
                $"Coverage rule does not choose a run when successful evidence is duplicated with {extra}");
        }

        CheckInvalid(() => RequiredModuleCoverageRule.Evaluate([], []), "empty required scope", check);
        CheckInvalid(() => RequiredModuleCoverageRule.Evaluate(["01", "01"], []), "duplicate required IDs", check);
        CheckInvalid(() => RequiredModuleCoverageRule.Evaluate(["1"], []), "noncatalog required ID", check);
        CheckInvalid(() => RequiredModuleCoverageRule.Evaluate(["01"], [new("41", RunStatus.Success)]),
            "noncatalog evidence ID", check);
        CheckInvalid(() => RequiredModuleCoverageRule.Evaluate(["01"], [new("01", (RunStatus)999)]),
            "undefined run status", check);
    }

    private static void CheckInvalid(Action action, string input, Action<bool, string> check)
    {
        bool rejected = false;
        try
        {
            action();
        }
        catch (ArgumentException)
        {
            rejected = true;
        }

        check(rejected, $"Coverage rule rejects {input}");
    }
}
