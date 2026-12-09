using EMI.Application;

internal static class ScanBudgetAllocationTests
{
    public static void Run(Action<bool, string> check)
    {
        var requests = new[] { new ScanBudgetRequest("04", TimeSpan.FromSeconds(4)),
            new ScanBudgetRequest("03", TimeSpan.FromSeconds(4)),
            new ScanBudgetRequest("01", TimeSpan.FromSeconds(1)) };
        var plan = ScanBudgetAllocation.Plan(TimeSpan.FromSeconds(6), requests);
        check(plan.IsValid && plan.Unallocated == TimeSpan.Zero &&
            plan.Slots.Select(s => s.ModuleId).SequenceEqual(["04", "03", "01"]),
            "Allocation preserves prescribed order and consumes at most the budget");
        check(plan.Slots[0].Decision == new CollectorBudgetDecision(CollectorBudgetStatus.Allowed,
            TimeSpan.FromSeconds(4), false), "First request fits");
        check(plan.Slots[1].Decision == new CollectorBudgetDecision(CollectorBudgetStatus.Allowed,
            TimeSpan.FromSeconds(2), true), "Second request is clamped");
        check(plan.Slots[2].Decision.Status == CollectorBudgetStatus.Exhausted, "Later requests get no allocation");
        check(!ScanBudgetAllocation.Plan(TimeSpan.Zero, [requests[0], requests[0]]).IsValid,
            "Duplicate IDs remain invalid after exhaustion");
        check(ScanBudgetAllocation.Plan(TimeSpan.Zero, [new("99", TimeSpan.FromSeconds(1))]).Slots.Count == 0,
            "Unknown module produces no partial plan");
        check(ScanBudgetAllocation.Plan(TimeSpan.MaxValue, [new("01", TimeSpan.MaxValue)]).Unallocated ==
            TimeSpan.Zero, "Elapsed arithmetic does not overflow");
        check(ScanBudgetAllocation.Plan(TimeSpan.FromSeconds(10), []).Unallocated == TimeSpan.FromSeconds(10),
            "Empty request list leaves the entire budget");
    }
}
