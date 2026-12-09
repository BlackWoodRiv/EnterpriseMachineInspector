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

        ScanBudgetRequest[] tickRequests =
        [
            new("03", TimeSpan.FromTicks(1)),
            new("04", TimeSpan.FromTicks(2)),
            new("09", TimeSpan.FromTicks(4))
        ];
        int[][] permutations = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
        bool exactBoundary = true;
        foreach (var ordering in permutations)
        foreach (int totalTicks in Enumerable.Range(0, 9))
        {
            var ordered = ordering.Select(index => tickRequests[index]).ToArray();
            var allocation = ScanBudgetAllocation.Plan(TimeSpan.FromTicks(totalTicks), ordered);
            var budgetState = ScanBudgetAllocation.SummarizeCoverage(TimeSpan.FromTicks(totalTicks), ordered);
            long start = 0;
            int full = 0, partial = 0, exhausted = 0;
            for (int i = 0; i < ordered.Length; i++)
            {
                long end = start + ordered[i].Maximum.Ticks;
                long granted = Math.Max(0, Math.Min(end, totalTicks) - start);
                var actual = allocation.Slots[i];
                exactBoundary &= actual.ModuleId == ordered[i].ModuleId && actual.Decision.AllowedDuration.Ticks == granted;
                if (granted == 0) exhausted++;
                else if (granted < end - start) partial++;
                else full++;
                start = end;
            }
            exactBoundary &= budgetState.FullyAllocatedSlots == full && budgetState.ClampedSlots == partial &&
                budgetState.UnallocatedSlots == exhausted && allocation.Unallocated.Ticks == Math.Max(0, totalTicks - start);
        }
        check(exactBoundary,
            "All tick-level boundaries across six orderings preserve caller priority, allowance and aggregate coverage");
    }
}
