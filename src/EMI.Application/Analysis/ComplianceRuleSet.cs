using EMI.Domain;

namespace EMI.Application.Analysis;

/// <summary>Result of one rule in a versioned set. It is not a certification claim.</summary>
public enum ComplianceOutcome { NotApplicable, Pass, Fail, Unknown, Waived }

public enum ComplianceApplicability { Unknown, Applies, DoesNotApply }

public sealed record ComplianceRuleEvidence(
    string RuleId, ComplianceApplicability Applicability, ComplianceCriterionEvidence Criterion);

public enum ComplianceCriterionEvidence { Unknown, Satisfied, ExplicitlyUnsatisfied }

public enum ComplianceCriterionOutcome { CoverageBlocked, Unknown, Satisfied, Noncompliant }

public readonly record struct ComplianceCriterionAssessment(
    ComplianceCriterionOutcome Outcome, int BlockedModules);

public readonly record struct ComplianceCriterionCounts(
    int Satisfied, int Noncompliant, int CoverageBlocked, int Unknown);

/// <summary>
/// One organization-defined rule: the collectors whose successful coverage it requires, and the
/// collectors whose observation makes it applicable. An empty applicability list means always.
/// </summary>
public sealed record ComplianceRule(
    string RuleId,
    IReadOnlyList<string> RequiredModuleIds,
    IReadOnlyList<string> AppliesWhenModuleIds);

/// <summary>Time-bound exception for one rule. An expired waiver has no effect.</summary>
public sealed record RuleWaiver(string RuleId, string Reason, DateTimeOffset ExpiresUtc);

public sealed record RuleResult(string RuleId, ComplianceOutcome Outcome, string? WaiverReason);

public sealed record ComplianceEvaluation(
    string RuleSetVersion,
    DateTimeOffset EvaluatedAtUtc,
    IReadOnlyList<RuleResult> Rules,
    int PassCount,
    int FailCount,
    int UnknownCount,
    int WaivedCount,
    int NotApplicableCount);

/// <summary>
/// Immutable versioned rule set. It records the policy version, applies only to explicitly listed
/// catalog modules, and keeps missing or ambiguous evidence Unknown instead of failing silently.
/// </summary>
public sealed class ComplianceRuleSet
{
    public const int MaxRules = 256;
    public const int MaxCriterionClaims = MaxRules * 2;
    public const int MaxCoverageRows = 80;
    public const int MaxModulesPerRule = 40;
    public const int MaxVersionLength = 32;
    public const int MaxReasonLength = 256;

    private static readonly HashSet<string> CatalogIds = new(Catalog.All.Select(module => module.Id), StringComparer.Ordinal);

    private ComplianceRuleSet(string version, ComplianceRule[] rules, Dictionary<string, RuleWaiver> waivers)
    {
        Version = version;
        Rules = Array.AsReadOnly(rules);
        Waivers = waivers;
    }

    /// <summary>Policy version string, for example <c>2026.1</c>.</summary>
    public string Version { get; }

    /// <summary>Rules sorted by ordinal rule ID.</summary>
    public IReadOnlyList<ComplianceRule> Rules { get; }

    /// <summary>At most one waiver per rule, keyed by rule ID.</summary>
    public IReadOnlyDictionary<string, RuleWaiver> Waivers { get; }

    /// <summary>
    /// Validates and snapshots the rules and waivers. Duplicate rule IDs, non-catalog modules and
    /// waivers for absent rules are rejected, so the set cannot contain a rule that never applies.
    /// </summary>
    /// <exception cref="ArgumentException">A field is missing, malformed, unknown or duplicated.</exception>
    public static ComplianceRuleSet Create(
        string version, IEnumerable<ComplianceRule> rules, IEnumerable<RuleWaiver>? waivers = null)
    {
        ArgumentNullException.ThrowIfNull(rules);
        string policyVersion = version?.Trim() ?? string.Empty;
        if (policyVersion.Length is 0 or > MaxVersionLength ||
            !policyVersion.All(character => char.IsAsciiDigit(character) || character is '.' or '-'))
            throw new ArgumentException("A numeric policy version is required.", nameof(version));

        var accepted = new List<ComplianceRule>();
        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (var rule in rules)
        {
            if (rule is null)
                throw new ArgumentException("Rules cannot contain null rows.", nameof(rules));
            if (accepted.Count >= MaxRules)
                throw new ArgumentException("Rule limit exceeded.", nameof(rules));

            string ruleId = rule.RuleId?.Trim() ?? string.Empty;
            if (ruleId.Length is 0 or > 64 || !char.IsAsciiLetterOrDigit(ruleId[0]) ||
                !ruleId.All(character => char.IsAsciiLetterOrDigit(character) || character is '-' or '_' or '.'))
                throw new ArgumentException("Rule IDs must use bounded identifier syntax.", nameof(rules));
            if (!ids.Add(ruleId))
                throw new ArgumentException("Rule IDs must be unique.", nameof(rules));

            var required = ValidateModules(rule.RequiredModuleIds, nameof(rule.RequiredModuleIds), minimum: 1);
            var appliesWhen = ValidateModules(rule.AppliesWhenModuleIds, nameof(rule.AppliesWhenModuleIds), minimum: 0);
            accepted.Add(new(ruleId, required, appliesWhen));
        }

        var acceptedWaivers = new Dictionary<string, RuleWaiver>(StringComparer.Ordinal);
        if (waivers is not null)
        {
            foreach (var waiver in waivers)
            {
                if (waiver is null)
                    throw new ArgumentException("Waivers cannot contain null rows.", nameof(waivers));
                string ruleId = waiver.RuleId?.Trim() ?? string.Empty;
                if (!ids.Contains(ruleId))
                    throw new ArgumentException("A waiver must name a rule in the same set.", nameof(waivers));
                if (!acceptedWaivers.TryAdd(ruleId, waiver with { RuleId = ruleId }))
                    throw new ArgumentException("One rule can have at most one waiver.", nameof(waivers));
                if (waiver.ExpiresUtc == default)
                    throw new ArgumentException("A waiver needs an expiry time.", nameof(waivers));

                string reason = waiver.Reason?.Trim() ?? string.Empty;
                if (reason.Length is 0 or > MaxReasonLength ||
                    reason.Any(character => !char.IsAsciiLetterOrDigit(character) &&
                        character is not (' ' or '-' or '_' or '.' or ',' or ':' or ';' or '(' or ')' or '/')))
                    throw new ArgumentException("A waiver reason is required and must be plain text.", nameof(waivers));
                acceptedWaivers[ruleId] = waiver with { RuleId = ruleId, Reason = reason };
            }
        }

        return new(policyVersion,
            accepted.OrderBy(rule => rule.RuleId, StringComparer.Ordinal).ToArray(),
            acceptedWaivers);
    }

    /// <summary>
    /// Evaluates every rule against supplied normalized coverage evidence. A rule whose applicability
    /// cannot be decided stays Unknown, an unexpired waiver converts a failure to Waived, and an
    /// expired waiver leaves the failure visible.
    /// </summary>
    /// <exception cref="ArgumentException">The evidence contains unknown or duplicated catalog IDs.</exception>
    public ComplianceEvaluation Evaluate(
        DateTimeOffset evaluatedAtUtc, IEnumerable<ModuleCoverageEvidence> evidence)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        if (evaluatedAtUtc == default)
            throw new ArgumentException("The evaluation time is required.", nameof(evaluatedAtUtc));

        var supplied = evidence.ToArray();
        return SummarizeRules(evaluatedAtUtc, Rules.Select(rule => EvaluateRule(rule, evaluatedAtUtc, supplied)));
    }

    /// <summary>
    /// Evaluates normalized organization-defined criteria without inferring applicability from a
    /// module's coverage. Callers explicitly provide applicability and criterion facts for each
    /// rule ID. Missing or conflicting claims stay unknown, and only explicit noncompliance with
    /// successful required coverage can be waived. The coverage-only evaluator is unchanged.
    /// </summary>
    public ComplianceEvaluation EvaluateEvidenceCriteria(
        DateTimeOffset evaluatedAtUtc, IEnumerable<ModuleCoverageEvidence> coverage,
        IEnumerable<ComplianceRuleEvidence> claims)
    {
        ArgumentNullException.ThrowIfNull(coverage);
        ArgumentNullException.ThrowIfNull(claims);
        if (evaluatedAtUtc == default)
            throw new ArgumentException("The evaluation time is required.", nameof(evaluatedAtUtc));

        var supplied = coverage.Take(MaxCoverageRows + 1).ToArray();
        if (supplied.Length > MaxCoverageRows ||
            supplied.Any(row => row is null || row.ModuleId is null ||
                !CatalogIds.Contains(row.ModuleId) || !Enum.IsDefined(row.Status)))
            throw new ArgumentException("Coverage must contain bounded, known module evidence.", nameof(coverage));

        var ids = Rules.Select(rule => rule.RuleId).ToHashSet(StringComparer.Ordinal);
        var accepted = new Dictionary<string, ComplianceRuleEvidence>(StringComparer.Ordinal);
        var conflicts = new HashSet<string>(StringComparer.Ordinal);
        int count = 0;
        foreach (var claim in claims)
        {
            if (++count > MaxCriterionClaims || claim is null || claim.RuleId is null ||
                !ids.Contains(claim.RuleId) || !Enum.IsDefined(claim.Applicability) ||
                !Enum.IsDefined(claim.Criterion) ||
                (claim.Applicability != ComplianceApplicability.Applies &&
                    claim.Criterion != ComplianceCriterionEvidence.Unknown))
                throw new ArgumentException("Claims must be bounded and consistent with known rules.", nameof(claims));
            if (accepted.TryGetValue(claim.RuleId, out var first) && first != claim)
                conflicts.Add(claim.RuleId);
            else
                accepted.TryAdd(claim.RuleId, claim);
        }

        return SummarizeRules(evaluatedAtUtc.ToUniversalTime(), Rules.Select(rule =>
        {
            if (conflicts.Contains(rule.RuleId) || !accepted.TryGetValue(rule.RuleId, out var claim))
                return new RuleResult(rule.RuleId, ComplianceOutcome.Unknown, null);
            if (claim.Applicability == ComplianceApplicability.DoesNotApply)
                return new RuleResult(rule.RuleId, ComplianceOutcome.NotApplicable, null);
            if (claim.Applicability == ComplianceApplicability.Unknown)
                return new RuleResult(rule.RuleId, ComplianceOutcome.Unknown, null);

            return AssessCriterion(rule.RequiredModuleIds, supplied, claim.Criterion).Outcome switch
            {
                ComplianceCriterionOutcome.Satisfied => new RuleResult(rule.RuleId, ComplianceOutcome.Pass, null),
                ComplianceCriterionOutcome.Noncompliant => Waived(rule, evaluatedAtUtc),
                _ => new RuleResult(rule.RuleId, ComplianceOutcome.Unknown, null)
            };
        }));
    }

    private ComplianceEvaluation SummarizeRules(DateTimeOffset evaluatedAtUtc, IEnumerable<RuleResult> evaluated)
    {
        var results = evaluated.ToArray();
        return new(Version, evaluatedAtUtc, Array.AsReadOnly(results),
            results.Count(result => result.Outcome == ComplianceOutcome.Pass),
            results.Count(result => result.Outcome == ComplianceOutcome.Fail),
            results.Count(result => result.Outcome == ComplianceOutcome.Unknown),
            results.Count(result => result.Outcome == ComplianceOutcome.Waived),
            results.Count(result => result.Outcome == ComplianceOutcome.NotApplicable));
    }

    /// <summary>
    /// Evaluates a caller-supplied policy criterion only after required module coverage is established.
    /// A collector's operational failure or skip is not explicit policy noncompliance. This method
    /// does not alter the coverage-only rule results or certify a host.
    /// </summary>
    public static ComplianceCriterionAssessment AssessCriterion(
        IEnumerable<string> requiredModuleIds, IEnumerable<ModuleCoverageEvidence> coverage,
        ComplianceCriterionEvidence criterion)
    {
        if (!Enum.IsDefined(criterion))
            throw new ArgumentOutOfRangeException(nameof(criterion));

        var result = RequiredModuleCoverageRule.Evaluate(requiredModuleIds, coverage);
        int blocked = result.Modules.Count(module => module.Outcome != CoverageRuleOutcome.Pass);
        if (blocked != 0)
            return new(ComplianceCriterionOutcome.CoverageBlocked, blocked);

        return new(criterion switch
        {
            ComplianceCriterionEvidence.Satisfied => ComplianceCriterionOutcome.Satisfied,
            ComplianceCriterionEvidence.ExplicitlyUnsatisfied => ComplianceCriterionOutcome.Noncompliant,
            _ => ComplianceCriterionOutcome.Unknown
        }, 0);
    }

    /// <summary>
    /// Counts independent caller-supplied criterion assessments. A blocked criterion never counts
    /// as explicit noncompliance. No rule IDs, waiver text or certification claims are returned.
    /// </summary>
    public static ComplianceCriterionCounts? SummarizeCriteria(IReadOnlyList<ComplianceCriterionAssessment> assessments)
    {
        ArgumentNullException.ThrowIfNull(assessments);
        if (assessments.Count > MaxRules)
            return null;

        int satisfied = 0, noncompliant = 0, blocked = 0, unknown = 0;
        foreach (var assessment in assessments)
        {
            if (assessment.BlockedModules < 0 || assessment.BlockedModules > MaxModulesPerRule ||
                (assessment.Outcome == ComplianceCriterionOutcome.CoverageBlocked) != (assessment.BlockedModules > 0))
                return null;

            switch (assessment.Outcome)
            {
                case ComplianceCriterionOutcome.Satisfied: satisfied++; break;
                case ComplianceCriterionOutcome.Noncompliant: noncompliant++; break;
                case ComplianceCriterionOutcome.CoverageBlocked: blocked++; break;
                case ComplianceCriterionOutcome.Unknown: unknown++; break;
                default: return null;
            }
        }
        return new(satisfied, noncompliant, blocked, unknown);
    }

    private RuleResult EvaluateRule(
        ComplianceRule rule, DateTimeOffset evaluatedAtUtc, ModuleCoverageEvidence[] evidence)
    {
        if (rule.AppliesWhenModuleIds.Count > 0)
        {
            var observed = evidence.Where(item => rule.AppliesWhenModuleIds.Contains(item.ModuleId)).ToArray();
            bool ambiguous = observed.GroupBy(item => item.ModuleId, StringComparer.Ordinal)
                .Any(group => group.Count() > 1);
            if (ambiguous)
                return new(rule.RuleId, ComplianceOutcome.Unknown, null);
            if (!observed.Any(item => item.Status == RunStatus.Success))
                return new(rule.RuleId, ComplianceOutcome.NotApplicable, null);
        }

        var coverage = RequiredModuleCoverageRule.Evaluate(rule.RequiredModuleIds, evidence);
        return coverage.Outcome switch
        {
            CoverageRuleOutcome.Pass => new(rule.RuleId, ComplianceOutcome.Pass, null),
            CoverageRuleOutcome.Unknown => new(rule.RuleId, ComplianceOutcome.Unknown, null),
            _ => Waived(rule, evaluatedAtUtc)
        };
    }

    private RuleResult Waived(ComplianceRule rule, DateTimeOffset evaluatedAtUtc)
    {
        if (Waivers.TryGetValue(rule.RuleId, out var waiver) && waiver.ExpiresUtc > evaluatedAtUtc)
            return new(rule.RuleId, ComplianceOutcome.Waived, waiver.Reason);
        return new(rule.RuleId, ComplianceOutcome.Fail, null);
    }

    private static IReadOnlyList<string> ValidateModules(
        IReadOnlyList<string>? moduleIds, string parameter, int minimum)
    {
        if (moduleIds is null || moduleIds.Count < minimum || moduleIds.Count > MaxModulesPerRule)
            throw new ArgumentException($"A rule needs {minimum} to {MaxModulesPerRule} catalog modules.", parameter);

        var unique = new HashSet<string>(StringComparer.Ordinal);
        foreach (var id in moduleIds)
        {
            if (id is null || !CatalogIds.Contains(id) || !unique.Add(id))
                throw new ArgumentException("Rule modules must be unique catalog IDs.", parameter);
        }

        return Array.AsReadOnly(unique.Order(StringComparer.Ordinal).ToArray());
    }
}
