using EMI.Application;

internal static class ScanBudgetPolicyTests
{
    public static void Run(Action<bool, string> check)
    {
        var quick = new ScanBudgetPreset("quick", TimeSpan.FromMinutes(2), TimeSpan.FromSeconds(15));
        var custom = quick with { Profile = "custom" };
        check(ScanBudgetPolicy.Resolve("quick", [quick, custom]) ==
            new ScanBudgetPresetResolution(ScanBudgetPresetState.Resolved, quick), "Exact named profile policy");
        check(ScanBudgetPolicy.Resolve("custom", [quick, custom]).Preset == custom, "Exact custom policy");
        check(ScanBudgetPolicy.Resolve("standard", [quick]).State == ScanBudgetPresetState.Missing,
            "Unspecified profile budget is missing without fallback");
        check(ScanBudgetPolicy.Resolve("Quick", [quick]).State == ScanBudgetPresetState.InvalidPolicy,
            "Unknown profile is invalid");
        check(ScanBudgetPolicy.Resolve("quick", [quick, quick]).State == ScanBudgetPresetState.InvalidPolicy,
            "Duplicate profile policy is invalid");
        check(ScanBudgetPolicy.Resolve("quick", [quick with { Total = TimeSpan.Zero }]).State ==
            ScanBudgetPresetState.InvalidPolicy, "Nonpositive total is invalid");
        check(ScanBudgetPolicy.Resolve("quick", [quick with { CollectorMaximum = TimeSpan.FromMinutes(3) }]).State ==
            ScanBudgetPresetState.InvalidPolicy, "Collector cap cannot exceed total");
        check(ScanBudgetPolicy.Resolve("quick", Enumerable.Repeat(quick, 13).ToArray()).State ==
            ScanBudgetPresetState.InvalidPolicy, "Preset count is bounded");
    }
}
