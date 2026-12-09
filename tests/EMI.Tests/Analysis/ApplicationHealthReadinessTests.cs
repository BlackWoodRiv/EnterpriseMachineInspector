using System.Text.Json;
using EMI.Application.Analysis;

internal static class ApplicationHealthReadinessTests
{
    internal static void Run(Action<bool, string> check)
    {
        var ids = Enumerable.Range(1, 8).Select(i => new Guid(i, 0, 0, new byte[8])).ToArray();
        var required = ids[..7];
        RequiredComponentHealthEvidence?[] evidence =
        [
            new(ids[0], RequiredComponentOutcome.Passed),
            new(ids[0], RequiredComponentOutcome.Passed),
            new(ids[1], RequiredComponentOutcome.Failed),
            new(ids[2], RequiredComponentOutcome.Unknown),
            new(ids[3], RequiredComponentOutcome.Incomplete),
            new(ids[5], RequiredComponentOutcome.Failed),
            new(ids[5], RequiredComponentOutcome.Passed),
            new(ids[6], RequiredComponentOutcome.Passed),
            new(ids[6], (RequiredComponentOutcome)4),
            new(ids[7], RequiredComponentOutcome.Failed),
            new(Guid.Empty, RequiredComponentOutcome.Passed),
            null,
        ];

        var counts = ApplicationHealthReadiness.Evaluate(required, evidence);
        check(counts == new ApplicationHealthReadinessResult(ApplicationReadinessState.Failed,
            7, 1, 1, 1, 1, 1, 1, 1, 3, 1, 1),
            "Application readiness: known required failure dominates while retaining distinct uncertainty counts");
        check(ApplicationHealthReadiness.Evaluate(required.Reverse().ToArray(), evidence.Reverse().ToArray()) == counts,
            "Application readiness: outcome and counts are independent of input order");
        check(ApplicationHealthReadiness.Evaluate([ids[5]], [new(ids[5], RequiredComponentOutcome.Failed),
                new(ids[5], RequiredComponentOutcome.Passed)]) is
            { State: ApplicationReadinessState.Indeterminate, Failed: 0, Conflicting: 1 },
            "Application readiness: conflicting results do not prove a component failed");
        check(ApplicationHealthReadiness.Evaluate([ids[0]], [new(ids[0], RequiredComponentOutcome.Passed),
                new(ids[7], RequiredComponentOutcome.Failed)]) is
            { State: ApplicationReadinessState.RequirementsMet, OutOfScopeRows: 1 },
            "Application readiness: unrelated evidence cannot turn satisfied explicit checks into failure");
        check(ApplicationHealthReadiness.Evaluate([ids[1]], []) is
            { State: ApplicationReadinessState.Indeterminate, Missing: 1, Unknown: 0, Incomplete: 0 },
            "Application readiness: no observation differs from explicitly unknown or incomplete outcomes");
        check(ApplicationHealthReadiness.Evaluate([ids[6]], [new(ids[6], (RequiredComponentOutcome)99)]) is
            { State: ApplicationReadinessState.Indeterminate, InvalidComponents: 1, InvalidRows: 1, Missing: 0 },
            "Application readiness: an invalid claim does not count as absent evidence");
        check(ApplicationHealthReadiness.Evaluate([], []).State == ApplicationReadinessState.InvalidScope &&
            ApplicationHealthReadiness.Evaluate([ids[0], Guid.Empty], []).State == ApplicationReadinessState.InvalidScope &&
            ApplicationHealthReadiness.Evaluate([ids[0], ids[0]], []).State == ApplicationReadinessState.InvalidScope,
            "Application readiness: empty, malformed and duplicate requirement scopes are rejected");
        check(ApplicationHealthReadiness.Evaluate(
                Enumerable.Repeat(ids[0], ApplicationHealthReadiness.MaximumRequiredComponents + 1).ToArray(), [])
            is { State: ApplicationReadinessState.LimitExceeded, Required: 0 } &&
            ApplicationHealthReadiness.Evaluate([ids[0]],
                Enumerable.Repeat<RequiredComponentHealthEvidence?>(null, ApplicationHealthReadiness.MaximumEvidenceRows + 1)
                    .ToArray()) is { State: ApplicationReadinessState.LimitExceeded, InvalidRows: 0 },
            "Application readiness: over-limit inputs return no partial results");
        check(!JsonSerializer.Serialize(counts).Contains(ids[0].ToString(), StringComparison.OrdinalIgnoreCase),
            "Application readiness: serialization does not expose component identifiers");

        var explanation = ApplicationHealthReadiness.Explain(required, evidence);
        check(explanation.State == ApplicationReadinessState.Failed &&
            explanation.Reasons.SequenceEqual(Enum.GetValues<ReadinessReason>().Skip(2)
                .Select(reason => new ReadinessReasonCount(reason, 1))),
            "Readiness reasons separate known failure from each type of component uncertainty");
        check(ApplicationHealthReadiness.Explain([], []).Reasons.SequenceEqual(
                [new ReadinessReasonCount(ReadinessReason.InvalidScope, null)]) &&
            ApplicationHealthReadiness.Explain(
                Enumerable.Repeat(ids[0], ApplicationHealthReadiness.MaximumRequiredComponents + 1).ToArray(), [])
                .Reasons.SequenceEqual([new ReadinessReasonCount(ReadinessReason.LimitExceeded, null)]),
            "An assessment that could not run does not attribute invented counts to components");
        check(ApplicationHealthReadiness.Explain([ids[0]], [
                new(ids[0], RequiredComponentOutcome.Passed), new(ids[7], RequiredComponentOutcome.Failed)])
                .Reasons.Count == 0 &&
            !JsonSerializer.Serialize(explanation).Contains(ids[0].ToString(), StringComparison.OrdinalIgnoreCase),
            "Ignored rows do not become readiness failures and explanations contain no component identifiers");
    }
}
