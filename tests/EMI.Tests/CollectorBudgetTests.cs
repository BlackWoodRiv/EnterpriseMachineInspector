using EMI.Application;

internal static class CollectorBudgetTests
{
    public static void Run(Action<bool, string> check)
    {
        static TimeSpan S(int seconds) => TimeSpan.FromSeconds(seconds);

        check(CollectorBudget.Evaluate(S(100), S(10), S(30)) ==
            new CollectorBudgetDecision(CollectorBudgetStatus.Allowed, S(30), false),
            "An ample collector budget permits the configured maximum");
        check(CollectorBudget.Evaluate(S(100), S(95), S(30)) ==
            new CollectorBudgetDecision(CollectorBudgetStatus.Allowed, S(5), true),
            "A collector budget clamps the operation to the remaining duration");
        check(CollectorBudget.Evaluate(S(100), S(70), S(30)) ==
            new CollectorBudgetDecision(CollectorBudgetStatus.Allowed, S(30), false),
            "A maximum equal to the remaining duration is not clamped");
        check(CollectorBudget.Evaluate(S(100), S(100), S(30)) ==
            new CollectorBudgetDecision(CollectorBudgetStatus.Exhausted, TimeSpan.Zero, false),
            "Elapsed time at the total consumes the budget");
        check(CollectorBudget.Evaluate(S(100), S(101), S(30)).Status == CollectorBudgetStatus.Exhausted &&
            CollectorBudget.Evaluate(TimeSpan.Zero, TimeSpan.Zero, S(30)).Status ==
                CollectorBudgetStatus.Exhausted,
            "An overrun and an empty budget are exhausted");
        check(CollectorBudget.Evaluate(S(-1), TimeSpan.Zero, S(30)).Status ==
                CollectorBudgetStatus.InvalidConfiguration
            && CollectorBudget.Evaluate(S(100), S(-1), S(30)).Status ==
                CollectorBudgetStatus.InvalidConfiguration,
            "Negative total or elapsed input is invalid");
        check(CollectorBudget.Evaluate(S(100), S(100), TimeSpan.Zero) ==
                new CollectorBudgetDecision(CollectorBudgetStatus.InvalidConfiguration, TimeSpan.Zero, false)
            && CollectorBudget.Evaluate(S(100), TimeSpan.Zero, S(-1)).Status ==
                CollectorBudgetStatus.InvalidConfiguration,
            "An invalid operation maximum is not masked by exhaustion");
        check(CollectorBudget.Evaluate(TimeSpan.MaxValue, TimeSpan.MaxValue - TimeSpan.FromTicks(1),
                TimeSpan.MaxValue) == new CollectorBudgetDecision(
                    CollectorBudgetStatus.Allowed, TimeSpan.FromTicks(1), true)
            && CollectorBudget.Evaluate(TimeSpan.MaxValue, TimeSpan.Zero, TimeSpan.MaxValue) ==
                new CollectorBudgetDecision(CollectorBudgetStatus.Allowed, TimeSpan.MaxValue, false),
            "Extreme valid collector budgets do not overflow or truncate the remaining tick");
    }
}
