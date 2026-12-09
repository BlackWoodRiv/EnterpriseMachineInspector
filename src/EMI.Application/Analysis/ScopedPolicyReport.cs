using System.Text.Json;
using System.Text.Json.Serialization;

namespace EMI.Application.Analysis;

/// <summary>Offline report of policy outcomes within one explicitly named evidence scope.</summary>
public static class ScopedPolicyReport
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) }
    };

    /// <summary>
    /// Renders a self-contained JSON result from supplied normalized evidence. It does not collect
    /// observations, expose free-form waiver reasons, certify a machine, or change configuration.
    /// </summary>
    public static string RenderJson(
        string scopeId, ComplianceRuleSet rules, DateTimeOffset evaluatedAt,
        IEnumerable<ModuleCoverageEvidence> coverage, IEnumerable<ComplianceRuleEvidence> claims)
    {
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentNullException.ThrowIfNull(coverage);
        if (scopeId is not { Length: > 0 and <= 48 } || !char.IsAsciiLetterOrDigit(scopeId[0]) ||
            !scopeId.All(character => char.IsAsciiLetterOrDigit(character) || character is '-' or '_'))
            throw new ArgumentException("Expected a bounded opaque evidence scope ID.", nameof(scopeId));

        var supplied = coverage.Take(ComplianceRuleSet.MaxCoverageRows + 1).ToArray();
        var evaluation = rules.EvaluateEvidenceCriteria(evaluatedAt, supplied, claims);
        var rows = rules.Rules.Zip(evaluation.Rules, (rule, result) =>
        {
            // The evaluator can only emit Waived for a genuine scoped failure with a valid waiver.
            DateTimeOffset? exceptionExpiresAtUtc = result.Outcome == ComplianceOutcome.Waived
                ? rules.Waivers[rule.RuleId].ExpiresUtc.ToUniversalTime()
                : null;
            return new
            {
                result.RuleId,
                result.Outcome,
                rule.RequiredModuleIds,
                CoveredRequiredModules = rule.RequiredModuleIds.Count -
                    ComplianceRuleSet.AssessCriterion(rule.RequiredModuleIds, supplied,
                        ComplianceCriterionEvidence.Unknown).BlockedModules,
                ExceptionExpiresAtUtc = exceptionExpiresAtUtc
            };
        }).ToArray();

        return JsonSerializer.Serialize(new
        {
            SchemaVersion = 1,
            ScopeId = scopeId,
            evaluation.RuleSetVersion,
            evaluation.EvaluatedAtUtc,
            EvidenceScope = "supplied-normalized-evidence",
            Certification = false,
            RemediationPerformed = false,
            Summary = new
            {
                evaluation.PassCount, evaluation.FailCount, evaluation.UnknownCount,
                evaluation.WaivedCount, evaluation.NotApplicableCount
            },
            Rules = rows
        }, Json);
    }
}
