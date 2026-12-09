namespace EMI.Application;

public enum CollectorBudgetStatus
{
    InvalidConfiguration,
    Exhausted,
    Allowed
}

public readonly record struct CollectorBudgetDecision(
    CollectorBudgetStatus Status, TimeSpan AllowedDuration, bool IsClamped);

public static class CollectorBudget
{
    /// <summary>
    /// Calculates the next operation's allowed duration from a caller-owned elapsed time.
    /// A zero total budget is exhausted; negative durations and a nonpositive per-operation maximum are invalid.
    /// </summary>
    public static CollectorBudgetDecision Evaluate(
        TimeSpan total, TimeSpan elapsed, TimeSpan configuredMaximum)
    {
        if (total < TimeSpan.Zero || elapsed < TimeSpan.Zero || configuredMaximum <= TimeSpan.Zero)
            return new(CollectorBudgetStatus.InvalidConfiguration, TimeSpan.Zero, false);
        if (elapsed >= total)
            return new(CollectorBudgetStatus.Exhausted, TimeSpan.Zero, false);

        TimeSpan remaining = total - elapsed;
        return remaining < configuredMaximum
            ? new(CollectorBudgetStatus.Allowed, remaining, true)
            : new(CollectorBudgetStatus.Allowed, configuredMaximum, false);
    }
}
