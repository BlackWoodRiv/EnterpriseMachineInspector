using EMI.Application.Analysis;

internal static class IisAppPoolReadinessTests
{
    internal static void Run(Action<bool, string> check)
    {
        static Guid Key(int number) => new(number, 0, 0, new byte[8]);
        var site = Key(1);
        var pool = Key(2);
        var pair = new IisExpectedPoolAssignment(site, pool);
        var present = new IisPoolAssignmentObservation(site, pool, IisPoolAssignmentOutcome.Present);
        var other = new IisExpectedPoolAssignment(site, Key(3));
        check(IisAppPoolReadiness.Evaluate([pair, other], [present, present with { PoolKey = other.PoolKey }]) is
            { State: IisAppPoolReadinessState.Satisfied, Expected: 2, Satisfied: 2 },
            "Two expected pairs from the same site can each be satisfied");
        check(IisAppPoolReadiness.Evaluate([pair], [present with { PoolKey = other.PoolKey }]) is
            { State: IisAppPoolReadinessState.Unknown, Missing: 1, Unsatisfied: 0 },
            "An unrelated assignment cannot satisfy or disprove an expected pair");
        check(IisAppPoolReadiness.Evaluate([pair, other], [present with { Outcome = IisPoolAssignmentOutcome.Absent }]) is
            { State: IisAppPoolReadinessState.Unsatisfied, Unsatisfied: 1, Missing: 1 },
            "Explicit absent evidence stays distinct from a missing result");
        check(IisAppPoolReadiness.Evaluate([pair], [present, present]) is
            { State: IisAppPoolReadinessState.Unknown, Satisfied: 0, Ambiguous: 1 } &&
            IisAppPoolReadiness.Evaluate([pair], [present, present with { Outcome = IisPoolAssignmentOutcome.Absent }]) is
            { State: IisAppPoolReadinessState.Unknown, Unsatisfied: 0, Ambiguous: 1 },
            "Repeated and conflicting observations are ambiguous");
        check(IisAppPoolReadiness.Evaluate([pair], [present with { Outcome = IisPoolAssignmentOutcome.Unavailable }]) is
            { State: IisAppPoolReadinessState.Unknown, Unavailable: 1 } &&
            IisAppPoolReadiness.Evaluate([pair], [present with { Outcome = IisPoolAssignmentOutcome.Ambiguous }]) is
            { State: IisAppPoolReadinessState.Unknown, Ambiguous: 1 },
            "Explicit unavailable and ambiguous outcomes remain distinct");
        check(IisAppPoolReadiness.Evaluate([], [present]) is { State: IisAppPoolReadinessState.NoExpectations, Expected: 0 },
            "An empty expectation set does not satisfy readiness");
        check(IisAppPoolReadiness.Evaluate([pair, pair], [present]).State == IisAppPoolReadinessState.InvalidInput &&
            IisAppPoolReadiness.Evaluate([pair with { PoolKey = Guid.Empty }], [present]).State ==
            IisAppPoolReadinessState.InvalidInput, "Duplicate or empty expected identifiers are rejected");
        check(IisAppPoolReadiness.Evaluate([pair], [present, present with { SiteKey = Guid.Empty }]).State ==
            IisAppPoolReadinessState.InvalidInput &&
            IisAppPoolReadiness.Evaluate([pair], [present with { Outcome = (IisPoolAssignmentOutcome)99 }]).State ==
            IisAppPoolReadinessState.InvalidInput, "Malformed evidence cannot establish readiness");
        check(IisAppPoolReadiness.Evaluate([pair], Enumerable.Repeat(present, IisAppPoolReadiness.MaximumObservations + 1)) is
            { State: IisAppPoolReadinessState.LimitExceeded, Ambiguous: 0 } &&
            IisAppPoolReadiness.Evaluate(
                Enumerable.Range(1, IisAppPoolReadiness.MaximumExpectations + 1).Select(i => new IisExpectedPoolAssignment(site, Key(i))), []) is
            { State: IisAppPoolReadinessState.LimitExceeded, Expected: 0 },
            "Both input bounds reject oversized evidence without reporting partial counts");
    }
}
