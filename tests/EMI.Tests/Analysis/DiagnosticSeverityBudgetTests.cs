using EMI.Application.Analysis;

internal static class DiagnosticSeverityBudgetTests
{
    public static void Run(Action<bool, string> check)
    {
        const NormalizedDiagnosticSeverity unknown = NormalizedDiagnosticSeverity.Unknown;
        const NormalizedDiagnosticSeverity warning = NormalizedDiagnosticSeverity.Warning;
        const NormalizedDiagnosticSeverity error = NormalizedDiagnosticSeverity.Error;

        check(DiagnosticSeverityBudget.Evaluate([new(warning, 2), new(error, 0)], [new(warning, 2), new(error, 0)])
            .Outcome == DiagnosticBudgetOutcome.WithinBudget,
            "An inclusive severity limit accepts equality, including explicit zero");
        var missing = DiagnosticSeverityBudget.Evaluate([new(error, 0), new(warning, 2)], [new(warning, 1)]);
        check(missing.Outcome == DiagnosticBudgetOutcome.Unknown && missing.Checks[1] ==
                new DiagnosticSeverityBudgetCheck(error, 0, null, DiagnosticBudgetOutcome.Unknown),
            "An absent severity remains unknown and output rows are ordered by normalized severity");
        check(DiagnosticSeverityBudget.Evaluate([new(warning, 0), new(error, 2)], [new(error, 3)])
            .Outcome == DiagnosticBudgetOutcome.Exceeded, "A known violation remains a violation despite missing evidence");
        var uncertain = DiagnosticSeverityBudget.Evaluate([new(error, 3)], [new(error, 2), new(unknown, 2)]);
        check(uncertain.Outcome == DiagnosticBudgetOutcome.Unknown && uncertain.Checks[0].ObservedCount == 2,
            "Potentially relevant unclassified events prevent a falsely passing verdict");
        check(DiagnosticSeverityBudget.Evaluate([new(error, 3)], [new(error, 2), new(unknown, 1)])
            .Outcome == DiagnosticBudgetOutcome.WithinBudget,
            "Enough remaining allowance accommodates all unclassified events");
        check(DiagnosticSeverityBudget.Evaluate([new(unknown, 0)], [new(unknown, 1)])
            .Outcome == DiagnosticBudgetOutcome.Exceeded, "An explicit unclassified severity limit is enforceable");
        check(DiagnosticSeverityBudget.Evaluate([new(error, long.MaxValue)], [new(error, long.MaxValue), new(unknown, 1)])
            .Outcome == DiagnosticBudgetOutcome.Unknown, "Unknown allowance is compared without addition overflow");
        check(DiagnosticSeverityBudget.Evaluate([new(error, 1)], [new(error, 2), new(warning, -1)]) is
            { Outcome: DiagnosticBudgetOutcome.InvalidEvidence, Checks.Count: 0 },
            "A malformed counter invalidates the evaluation rather than exposing partial results");
        check(DiagnosticSeverityBudget.Evaluate([new(error, 1)], [new(error, 2), new(error, 2)]).Outcome ==
                DiagnosticBudgetOutcome.InvalidEvidence
            && DiagnosticSeverityBudget.Evaluate([new(error, 1)], [new((NormalizedDiagnosticSeverity)99, 2)])
                .Outcome == DiagnosticBudgetOutcome.InvalidEvidence,
            "Duplicate or unnormalized counters are invalid, not silently merged");
        check(Throws(() => DiagnosticSeverityBudget.Evaluate([], []))
            && Throws(() => DiagnosticSeverityBudget.Evaluate([new(error, -1)], []))
            && Throws(() => DiagnosticSeverityBudget.Evaluate([new(error, 0), new(error, 1)], []))
            && Throws(() => DiagnosticSeverityBudget.Evaluate([new((NormalizedDiagnosticSeverity)99, 0)], [])),
            "Empty, negative, duplicated or unnormalized limit configuration is rejected");
    }

    private static bool Throws(Action action)
    {
        try { action(); return false; }
        catch (ArgumentException) { return true; }
    }
}
