namespace EMI.Application.Analysis;

public enum RequiredComponentOutcome { Passed, Failed, Unknown, Incomplete }

public sealed record RequiredComponentHealthEvidence(Guid ComponentKey, RequiredComponentOutcome Outcome);

/// <summary>Readiness of the explicitly supplied checks, not a finding of application availability.</summary>
public enum ApplicationReadinessState { RequirementsMet, Failed, Indeterminate, InvalidScope, LimitExceeded }

public readonly record struct ApplicationHealthReadinessResult(
    ApplicationReadinessState State,
    int Required,
    int Passed,
    int Failed,
    int Unknown,
    int Incomplete,
    int Missing,
    int Conflicting,
    int InvalidComponents,
    int InvalidRows,
    int DuplicateRows,
    int OutOfScopeRows);

public enum ReadinessReason
{
    InvalidScope, LimitExceeded, RequiredFailed, Conflicting, Invalid, Missing, Incomplete, Unknown
}

public readonly record struct ReadinessReasonCount(ReadinessReason Reason, int? AffectedComponents);

public sealed record ReadinessExplanation(
    ApplicationReadinessState State, IReadOnlyList<ReadinessReasonCount> Reasons);

public static class ApplicationHealthReadiness
{
    public const int MaximumRequiredComponents = 256;
    public const int MaximumEvidenceRows = 4096;

    /// <summary>
    /// Rolls up supplied, normalized outcomes for a nonempty explicit set of required components.
    /// Identical claims are deduplicated; contradictory or malformed evidence for one component
    /// cannot certify its result. An independently known required failure dominates uncertainty.
    /// The output contains counts only. No runtime, liveness, or availability checks are performed.
    /// </summary>
    public static ApplicationHealthReadinessResult Evaluate(
        IReadOnlyList<Guid> requiredComponents, IReadOnlyList<RequiredComponentHealthEvidence?> evidence)
    {
        ArgumentNullException.ThrowIfNull(requiredComponents);
        ArgumentNullException.ThrowIfNull(evidence);
        if (requiredComponents.Count > MaximumRequiredComponents || evidence.Count > MaximumEvidenceRows)
            return Empty(ApplicationReadinessState.LimitExceeded);
        if (requiredComponents.Count == 0)
            return Empty(ApplicationReadinessState.InvalidScope);

        var components = new Dictionary<Guid, (int Outcomes, bool Invalid)>();
        foreach (Guid component in requiredComponents)
        {
            if (component == Guid.Empty || !components.TryAdd(component, default))
                return Empty(ApplicationReadinessState.InvalidScope);
        }

        int invalidRows = 0, duplicateRows = 0, outOfScope = 0;
        foreach (var row in evidence)
        {
            if (row is null || row.ComponentKey == Guid.Empty)
            {
                invalidRows++;
                continue;
            }

            bool isRequired = components.TryGetValue(row.ComponentKey, out var claims);
            if (!Enum.IsDefined(row.Outcome))
            {
                invalidRows++;
                if (isRequired)
                    components[row.ComponentKey] = (claims.Outcomes, true);
                continue;
            }

            if (!isRequired)
            {
                outOfScope++;
                continue;
            }

            int bit = 1 << (int)row.Outcome;
            if ((claims.Outcomes & bit) != 0)
                duplicateRows++;
            else
                components[row.ComponentKey] = (claims.Outcomes | bit, claims.Invalid);
        }

        int passed = 0, failed = 0, unknown = 0, incomplete = 0, missing = 0, conflicting = 0, invalidComponents = 0;
        foreach (var claims in components.Values)
        {
            if (claims.Invalid)
            {
                invalidComponents++;
                continue;
            }

            switch (claims.Outcomes)
            {
                case 0: missing++; break;
                case 1 << (int)RequiredComponentOutcome.Passed: passed++; break;
                case 1 << (int)RequiredComponentOutcome.Failed: failed++; break;
                case 1 << (int)RequiredComponentOutcome.Unknown: unknown++; break;
                case 1 << (int)RequiredComponentOutcome.Incomplete: incomplete++; break;
                default: conflicting++; break;
            }
        }

        var state = failed > 0 ? ApplicationReadinessState.Failed
            : passed == components.Count ? ApplicationReadinessState.RequirementsMet
            : ApplicationReadinessState.Indeterminate;
        return new(state, components.Count, passed, failed, unknown, incomplete, missing,
            conflicting, invalidComponents, invalidRows, duplicateRows, outOfScope);
    }

    /// <summary>
    /// Explains the decision using affected component counts, not identifiers or raw evidence.
    /// Scope and limit errors have no component count because the assessment did not run.
    /// </summary>
    public static ReadinessExplanation Explain(
        IReadOnlyList<Guid> requiredComponents, IReadOnlyList<RequiredComponentHealthEvidence?> evidence)
    {
        var result = Evaluate(requiredComponents, evidence);
        if (result.State is ApplicationReadinessState.InvalidScope or ApplicationReadinessState.LimitExceeded)
            return new(result.State, Array.AsReadOnly(new[]
            {
                new ReadinessReasonCount(result.State == ApplicationReadinessState.InvalidScope
                    ? ReadinessReason.InvalidScope : ReadinessReason.LimitExceeded, null)
            }));

        var reasons = new List<ReadinessReasonCount>();
        Add(ReadinessReason.RequiredFailed, result.Failed);
        Add(ReadinessReason.Conflicting, result.Conflicting);
        Add(ReadinessReason.Invalid, result.InvalidComponents);
        Add(ReadinessReason.Missing, result.Missing);
        Add(ReadinessReason.Incomplete, result.Incomplete);
        Add(ReadinessReason.Unknown, result.Unknown);
        return new(result.State, reasons.AsReadOnly());

        void Add(ReadinessReason reason, int count)
        {
            if (count > 0)
                reasons.Add(new(reason, count));
        }
    }

    private static ApplicationHealthReadinessResult Empty(ApplicationReadinessState state) =>
        default(ApplicationHealthReadinessResult) with { State = state };
}
