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

        check(ScanBudgetAllocation.SummarizeCoverage(TimeSpan.FromSeconds(6), requests) ==
                new ScanPlanCoverage(ScanPlanCoverageState.Truncated, 1, 1, 1) &&
            ScanBudgetAllocation.SummarizeCoverage(TimeSpan.FromSeconds(2), [requests[0]]) ==
                new ScanPlanCoverage(ScanPlanCoverageState.Truncated, 0, 1, 0),
            "A shortened last slot is truncated even if no request is completely excluded");
        check(ScanBudgetAllocation.SummarizeCoverage(TimeSpan.Zero, requests) ==
                new ScanPlanCoverage(ScanPlanCoverageState.NoAllocation, 0, 0, 3) &&
            ScanBudgetAllocation.SummarizeCoverage(TimeSpan.Zero, []).State == ScanPlanCoverageState.NoRequests &&
            ScanBudgetAllocation.SummarizeCoverage(TimeSpan.Zero, [requests[0], requests[0]]).State ==
                ScanPlanCoverageState.InvalidPlan,
            "An exhausted plan, no requests and invalid inputs have separate planning states");
        check(ScanBudgetAllocation.SummarizeCoverage(TimeSpan.FromSeconds(9), requests) ==
            new ScanPlanCoverage(ScanPlanCoverageState.FullyAllocated, 3, 0, 0),
            "An exact budget funds all planned slots without claiming runtime completion");
    }
}
