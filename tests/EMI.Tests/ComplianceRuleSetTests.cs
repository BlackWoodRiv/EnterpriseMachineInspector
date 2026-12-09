using EMI.Application.Analysis;
using EMI.Domain;

internal static class ComplianceRuleSetTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 9, 9, 0, 0, TimeSpan.Zero);

    public static void Run(Action<bool, string> check)
    {
        check(ComplianceRuleSet.AssessCriterion(["03", "04"],
                [new("03", RunStatus.Failed), new("04", RunStatus.AccessDenied)],
                ComplianceCriterionEvidence.ExplicitlyUnsatisfied) ==
            new ComplianceCriterionAssessment(ComplianceCriterionOutcome.CoverageBlocked, 2),
            "Failed and inaccessible collector coverage block a verdict rather than imply noncompliance");
        check(ComplianceRuleSet.AssessCriterion(["03"], [new("03", RunStatus.Success)],
                ComplianceCriterionEvidence.ExplicitlyUnsatisfied).Outcome == ComplianceCriterionOutcome.Noncompliant &&
            ComplianceRuleSet.AssessCriterion(["03"], [new("03", RunStatus.Success)],
                ComplianceCriterionEvidence.Unknown).Outcome == ComplianceCriterionOutcome.Unknown &&
            ComplianceRuleSet.AssessCriterion(["03"], [new("03", RunStatus.Success)],
                ComplianceCriterionEvidence.Satisfied).Outcome == ComplianceCriterionOutcome.Satisfied,
            "With complete coverage, explicit noncompliance differs from unknown or satisfied policy evidence");
        check(ComplianceRuleSet.AssessCriterion(["03"], [new("03", RunStatus.Success), new("03", RunStatus.Success)],
                ComplianceCriterionEvidence.Satisfied).Outcome == ComplianceCriterionOutcome.CoverageBlocked,
            "Ambiguous coverage cannot certify an otherwise satisfied claim");

        var summarized = ComplianceRuleSet.SummarizeCriteria([
            new(ComplianceCriterionOutcome.Satisfied, 0), new(ComplianceCriterionOutcome.Unknown, 0),
            new(ComplianceCriterionOutcome.Noncompliant, 0), new(ComplianceCriterionOutcome.CoverageBlocked, 2),
            new(ComplianceCriterionOutcome.CoverageBlocked, 1)
        ]);
        check(summarized == new ComplianceCriterionCounts(1, 1, 2, 1) &&
            ComplianceRuleSet.SummarizeCriteria([]) == new ComplianceCriterionCounts(0, 0, 0, 0),
            "Aggregate counts retain blocked criteria and explicit noncompliance separately without inventing evidence");
        check(ComplianceRuleSet.SummarizeCriteria([new(ComplianceCriterionOutcome.Noncompliant, 1)]) is null &&
            ComplianceRuleSet.SummarizeCriteria([new(ComplianceCriterionOutcome.CoverageBlocked, 0)]) is null &&
            ComplianceRuleSet.SummarizeCriteria([new((ComplianceCriterionOutcome)99, 0)]) is null &&
            ComplianceRuleSet.SummarizeCriteria(new ComplianceCriterionAssessment[ComplianceRuleSet.MaxRules + 1]) is null,
            "Inconsistent states, unknown outcomes and oversized sets return no partial aggregate");

        CheckNormalizedRules(check);
        CheckScopedPolicyReport(check);

        var plain = ComplianceRuleSet.Create("2026.1",
            [new("rule-a", ["02", "03"], [])]);
        var pass = plain.Evaluate(Now, [new("02", RunStatus.Success), new("03", RunStatus.Success)]);
        check(pass.Rules.Single().Outcome == ComplianceOutcome.Pass && pass.PassCount == 1 &&
              pass.RuleSetVersion == "2026.1" && pass.EvaluatedAtUtc == Now,
            "A satisfied rule passes and the policy version and time are recorded");

        var unrequired = plain.Evaluate(Now,
            [new("02", RunStatus.Success), new("03", RunStatus.Success), new("07", RunStatus.Failed)]);
        check(unrequired.PassCount == 1 && unrequired.FailCount == 0,
            "Unrelated evidence does not change a satisfied rule");

        var fail = plain.Evaluate(Now, [new("02", RunStatus.Success), new("03", RunStatus.Failed)]);
        check(fail.Rules.Single().Outcome == ComplianceOutcome.Fail && fail.FailCount == 1,
            "A reported failure fails the rule");

        var partial = plain.Evaluate(Now, [new("02", RunStatus.Success), new("03", RunStatus.Partial)]);
        check(partial.Rules.Single().Outcome == ComplianceOutcome.Unknown && partial.UnknownCount == 1,
            "Partial coverage stays unknown instead of failing or passing");

        var missing = plain.Evaluate(Now, []);
        check(missing.Rules.Single().Outcome == ComplianceOutcome.Unknown,
            "Missing coverage is unknown");

        var waived = ComplianceRuleSet.Create("2026.1", [new("rule-a", ["03"], [])],
            [new("rule-a", "Approved migration window", Now.AddDays(1))])
            .Evaluate(Now, [new("03", RunStatus.Failed)]);
        check(waived.Rules.Single() is { Outcome: ComplianceOutcome.Waived, WaiverReason: "Approved migration window" } &&
              waived.WaivedCount == 1 && waived.FailCount == 0,
            "An unexpired waiver records the reason and does not hide the rule");

        var expired = ComplianceRuleSet.Create("2026.1", [new("rule-a", ["03"], [])],
            [new("rule-a", "Approved migration window", Now)])
            .Evaluate(Now, [new("03", RunStatus.Failed)]);
        check(expired.Rules.Single().Outcome == ComplianceOutcome.Fail && expired.WaivedCount == 0,
            "An expired waiver leaves the failure visible");

        var conditional = ComplianceRuleSet.Create("2026.1",
            [new("rule-b", ["09"], ["11"]), new("rule-c", ["17"], ["11"])]);
        var applicable = conditional.Evaluate(Now, [new("11", RunStatus.Success), new("09", RunStatus.Success)]);
        check(applicable.Rules.Single(rule => rule.RuleId == "rule-b").Outcome == ComplianceOutcome.Pass &&
              applicable.Rules.Single(rule => rule.RuleId == "rule-c").Outcome == ComplianceOutcome.Unknown &&
              applicable.NotApplicableCount == 0,
            "An applicability list decides which rules are evaluated");

        var notApplicable = conditional.Evaluate(Now, [new("09", RunStatus.Success)]);
        check(notApplicable.Rules.All(rule => rule.Outcome == ComplianceOutcome.NotApplicable) &&
              notApplicable.NotApplicableCount == 2,
            "A rule whose observed module is absent is not applicable");

        var ambiguous = conditional.Evaluate(Now,
            [new("11", RunStatus.Success), new("11", RunStatus.Partial)]);
        check(ambiguous.Rules.All(rule => rule.Outcome == ComplianceOutcome.Unknown),
            "Conflicting applicability evidence stays unknown");

        check(plain.Rules.Count == 1 && plain.Rules[0].AppliesWhenModuleIds.Count == 0 &&
              plain.Waivers.Count == 0,
            "An always-applicable rule has an empty applicability list");

        CheckRejected(() => ComplianceRuleSet.Create("2026.1",
            [new("rule-a", ["02"], []), new("rule-a", ["03"], [])]), check, "duplicate rule IDs");
        CheckRejected(() => ComplianceRuleSet.Create("2026.1", [new("rule-a", ["41"], [])]),
            check, "a non-catalog required module");
        CheckRejected(() => ComplianceRuleSet.Create("2026.1", [new("rule-a", [], [])]),
            check, "a rule without required modules");
        CheckRejected(() => ComplianceRuleSet.Create("2026.1", [new("bad/id", ["02"], [])]),
            check, "an invalid rule ID");
        CheckRejected(() => ComplianceRuleSet.Create("v2026", [new("rule-a", ["02"], [])]),
            check, "a non-numeric policy version");
        CheckRejected(() => ComplianceRuleSet.Create("2026.1", [new("rule-a", ["02"], [])],
            [new("rule-z", "Reason", Now)]), check, "a waiver for an absent rule");
        CheckRejected(() => ComplianceRuleSet.Create("2026.1", [new("rule-a", ["02"], [])],
            [new("rule-a", "One", Now), new("rule-a", "Two", Now)]), check, "duplicate waivers");
        CheckRejected(() => ComplianceRuleSet.Create("2026.1", [new("rule-a", ["02"], [])],
            [new("rule-a", " ", Now)]), check, "a blank waiver reason");
        CheckRejected(() => ComplianceRuleSet.Create("2026.1", [new("rule-a", ["02"], [])],
            [new("rule-a", "Reason", default)]), check, "a waiver without an expiry");
        CheckRejected(() => plain.Evaluate(default, []), check, "a missing evaluation time");
        CheckRejected(() => plain.Evaluate(Now, [new("41", RunStatus.Success)]),
            check, "evidence for a non-catalog module");
    }

    private static void CheckNormalizedRules(Action<bool, string> check)
    {
        var rules = ComplianceRuleSet.Create("2026.1", [
            new("waived", ["03"], ["11"]), new("outside", ["11"], ["11"]),
            new("passed", ["03"], []), new("missing", ["03"], []),
            new("blocked", ["09"], []), new("expired", ["03"], []),
            new("unknown", ["03"], [])
        ], [
            new("waived", "Temporary exception", Now.AddMinutes(1)),
            new("blocked", "Must not mask incomplete evidence", Now.AddDays(1)),
            new("expired", "Old exception", Now)
        ]);
        var claimPass = new ComplianceRuleEvidence("passed", ComplianceApplicability.Applies,
            ComplianceCriterionEvidence.Satisfied);
        ModuleCoverageEvidence[] coverage = [new("03", RunStatus.Success), new("09", RunStatus.Failed)];
        var evaluated = rules.EvaluateEvidenceCriteria(Now.ToOffset(TimeSpan.FromHours(4)), coverage, [
            claimPass, claimPass,
            new("waived", ComplianceApplicability.Applies, ComplianceCriterionEvidence.ExplicitlyUnsatisfied),
            new("expired", ComplianceApplicability.Applies, ComplianceCriterionEvidence.ExplicitlyUnsatisfied),
            new("blocked", ComplianceApplicability.Applies, ComplianceCriterionEvidence.ExplicitlyUnsatisfied),
            new("unknown", ComplianceApplicability.Unknown, ComplianceCriterionEvidence.Unknown),
            new("outside", ComplianceApplicability.DoesNotApply, ComplianceCriterionEvidence.Unknown)
        ]);
        check(evaluated is { RuleSetVersion: "2026.1", PassCount: 1, FailCount: 1, UnknownCount: 3,
            WaivedCount: 1, NotApplicableCount: 1 } && evaluated.EvaluatedAtUtc.Offset == TimeSpan.Zero &&
            evaluated.EvaluatedAtUtc == Now && evaluated.Rules.Select(x => x.RuleId)
                .SequenceEqual(["blocked", "expired", "missing", "outside", "passed", "unknown", "waived"]),
            "Normalized rule evaluation reports version, UTC instant, stable ordering and distinct outcomes");
        check(evaluated.Rules[0] is { Outcome: ComplianceOutcome.Unknown, WaiverReason: null } &&
            evaluated.Rules[^1] is { Outcome: ComplianceOutcome.Waived, WaiverReason: "Temporary exception" },
            "A waiver cannot turn missing coverage into accepted noncompliance");

        var conflict = claimPass with { Applicability = ComplianceApplicability.DoesNotApply,
            Criterion = ComplianceCriterionEvidence.Unknown };
        foreach (var ordered in new[] { new[] { claimPass, conflict, claimPass }, new[] { conflict, claimPass } })
            check(rules.EvaluateEvidenceCriteria(Now, coverage, ordered) is
                { UnknownCount: 7, PassCount: 0, NotApplicableCount: 0 },
                "Contradictory claims stay unknown regardless of claim order");

        check(rules.EvaluateEvidenceCriteria(Now, [new("03", RunStatus.Success), new("03", RunStatus.Success)],
                [claimPass]).PassCount == 0,
            "Ambiguous required coverage cannot pass a satisfied criterion");
        check(rules.EvaluateEvidenceCriteria(Now, coverage,
            [claimPass with { Criterion = ComplianceCriterionEvidence.Unknown }]).PassCount == 0,
            "Successful coverage alone cannot pass a rule with unknown criterion evidence");
        CheckRejected(() => rules.EvaluateEvidenceCriteria(Now, coverage,
            [claimPass with { RuleId = "absent" }]), check, "claim for a different policy");
        CheckRejected(() => rules.EvaluateEvidenceCriteria(Now, coverage,
            [claimPass with { Applicability = ComplianceApplicability.DoesNotApply }]), check,
            "contradictory applicability and criterion on one row");
        CheckRejected(() => rules.EvaluateEvidenceCriteria(Now, coverage,
            Enumerable.Repeat(claimPass, ComplianceRuleSet.MaxCriterionClaims + 1)), check,
            "oversized criterion evidence, including duplicates");
        CheckRejected(() => rules.EvaluateEvidenceCriteria(Now,
            Enumerable.Repeat(coverage[0], ComplianceRuleSet.MaxCoverageRows + 1), [claimPass]),
            check, "oversized normalized coverage");
        CheckRejected(() => rules.EvaluateEvidenceCriteria(Now, [new("03", (RunStatus)999)], []),
            check, "invalid coverage even without matching claims");
    }

    private static void CheckScopedPolicyReport(Action<bool, string> check)
    {
        var policy = ComplianceRuleSet.Create("2026.1", [
            new("waived", ["03"], []), new("expired", ["03"], []),
            new("uncertain", ["09"], []), new("other", ["11"], ["11"])
        ], [
            new("waived", "Private local approval rationale", Now.AddMinutes(15).ToOffset(TimeSpan.FromHours(2))),
            new("expired", "Old waiver", Now)
        ]);
        ModuleCoverageEvidence[] coverage = [new("03", RunStatus.Success), new("09", RunStatus.AccessDenied)];
        ComplianceRuleEvidence[] claims = [
            new("waived", ComplianceApplicability.Applies, ComplianceCriterionEvidence.ExplicitlyUnsatisfied),
            new("expired", ComplianceApplicability.Applies, ComplianceCriterionEvidence.ExplicitlyUnsatisfied),
            new("uncertain", ComplianceApplicability.Applies, ComplianceCriterionEvidence.Satisfied),
            new("other", ComplianceApplicability.DoesNotApply, ComplianceCriterionEvidence.Unknown)
        ];
        string payload = ScopedPolicyReport.RenderJson("scope-01", policy, Now, coverage, claims);
        using var report = System.Text.Json.JsonDocument.Parse(payload);
        var summary = report.RootElement;
        check(summary.GetProperty("schemaVersion").GetInt32() == 1 &&
            summary.GetProperty("scopeId").GetString() == "scope-01" &&
            summary.GetProperty("ruleSetVersion").GetString() == "2026.1" &&
            summary.GetProperty("evaluatedAtUtc").GetDateTimeOffset() == Now &&
            summary.GetProperty("evidenceScope").GetString() == "supplied-normalized-evidence" &&
            !summary.GetProperty("certification").GetBoolean() &&
            !summary.GetProperty("remediationPerformed").GetBoolean(),
            "Policy JSON declares exact evidence scope, version and non-certification");
        var rules = summary.GetProperty("rules").EnumerateArray().ToArray();
        var counts = summary.GetProperty("summary");
        check(rules.Select(row => row.GetProperty("ruleId").GetString())
                .SequenceEqual(["expired", "other", "uncertain", "waived"]) &&
            rules.Select(row => row.GetProperty("outcome").GetString())
                .SequenceEqual(["fail", "notApplicable", "unknown", "waived"]) &&
            counts.GetProperty("failCount").GetInt32() == 1 &&
            counts.GetProperty("unknownCount").GetInt32() == 1 && counts.GetProperty("waivedCount").GetInt32() == 1,
            "The report keeps explicit failures, missing coverage, nonapplicability and approved exceptions distinct");
        check(rules[3].GetProperty("exceptionExpiresAtUtc").GetDateTimeOffset() == Now.AddMinutes(15) &&
            rules[3].GetProperty("exceptionExpiresAtUtc").GetDateTimeOffset().Offset == TimeSpan.Zero &&
            rules.Take(3).All(row => row.GetProperty("exceptionExpiresAtUtc").ValueKind ==
                System.Text.Json.JsonValueKind.Null) &&
            !payload.Contains("Private local approval rationale", StringComparison.Ordinal),
            "Only active scoped waivers expose expiration, with no free-form rationale");
        check(rules[2].GetProperty("coveredRequiredModules").GetInt32() == 0 &&
            rules[2].GetProperty("requiredModuleIds")[0].GetString() == "09" &&
            rules[3].GetProperty("coveredRequiredModules").GetInt32() == 1 &&
            payload == ScopedPolicyReport.RenderJson("scope-01", policy, Now, coverage.Reverse(), claims.Reverse()),
            "Policy JSON records scoped required coverage and is deterministic under input reordering");
        CheckRejected(() => ScopedPolicyReport.RenderJson("private/file", policy, Now, coverage, claims),
            check, "a non-opaque report scope");
    }

    private static void CheckRejected(Action action, Action<bool, string> check, string input)
    {
        try
        {
            action();
        }
        catch (ArgumentException)
        {
            check(true, $"Compliance rule set rejects {input}");
            return;
        }

        check(false, $"Compliance rule set rejects {input}");
    }
}
