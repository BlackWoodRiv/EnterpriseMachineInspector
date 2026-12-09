namespace EMI.Application;

public readonly record struct ScanBudgetRequest(string ModuleId, TimeSpan Maximum);
public readonly record struct AllocatedScanSlot(string ModuleId, CollectorBudgetDecision Decision);

public enum ScanPlanCoverageState { InvalidPlan, NoRequests, NoAllocation, Truncated, FullyAllocated }

public readonly record struct ScanPlanCoverage(
    ScanPlanCoverageState State, int FullyAllocatedSlots, int ClampedSlots, int UnallocatedSlots);

public sealed record ScanBudgetAllocation(bool IsValid, TimeSpan Unallocated,
    IReadOnlyList<AllocatedScanSlot> Slots)
{
    /// <summary>
    /// Allocates a planning budget in explicit caller order. It does not read a clock,
    /// run a module, change consent, or claim that a runtime timeout can be enforced.
    /// </summary>
    public static ScanBudgetAllocation Plan(TimeSpan total, IReadOnlyList<ScanBudgetRequest> requests)
    {
        ArgumentNullException.ThrowIfNull(requests);
        if (total < TimeSpan.Zero || requests.Count > Catalog.All.Count)
            return Invalid();

        var known = Catalog.All.Select(module => module.Id).ToHashSet(StringComparer.Ordinal);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var slots = new List<AllocatedScanSlot>();
        var allocated = TimeSpan.Zero;

        foreach (var request in requests)
        {
            if (request.Maximum <= TimeSpan.Zero ||
                !known.Contains(request.ModuleId) || !seen.Add(request.ModuleId))
                return Invalid();

            var decision = CollectorBudget.Evaluate(total, allocated, request.Maximum);
            slots.Add(new(request.ModuleId, decision));
            // An allowed duration never exceeds the remaining budget.
            allocated += decision.AllowedDuration;
        }

        return new(true, total - allocated, slots.AsReadOnly());
    }

    /// <summary>
    /// Describes allowance in a newly validated plan, not actual completion, cancellation or timeout.
    /// </summary>
    public static ScanPlanCoverage SummarizeCoverage(TimeSpan total, IReadOnlyList<ScanBudgetRequest> requests)
    {
        var allocation = Plan(total, requests);
        if (!allocation.IsValid)
            return new(ScanPlanCoverageState.InvalidPlan, 0, 0, 0);
        if (allocation.Slots.Count == 0)
            return new(ScanPlanCoverageState.NoRequests, 0, 0, 0);

        int exhausted = allocation.Slots.Count(slot => slot.Decision.Status == CollectorBudgetStatus.Exhausted);
        int clamped = allocation.Slots.Count(slot => slot.Decision.IsClamped);
        int full = allocation.Slots.Count - exhausted - clamped;
        var state = exhausted == allocation.Slots.Count ? ScanPlanCoverageState.NoAllocation
            : exhausted != 0 || clamped != 0 ? ScanPlanCoverageState.Truncated
            : ScanPlanCoverageState.FullyAllocated;
        return new(state, full, clamped, exhausted);
    }

    private static ScanBudgetAllocation Invalid() => new(false, TimeSpan.Zero, []);
}
