using EMI.Application;

internal static class ModuleDeliveryProgressTests
{
    public static void Run(Action<bool, string> check)
    {
        const ModulePlatformValidation none = ModulePlatformValidation.NotVerified;
        const ModulePlatformValidation fixtures = ModulePlatformValidation.PortableFixtures;
        const ModulePlatformValidation windowsPartial = ModulePlatformValidation.WindowsPartial;
        const ModulePlatformValidation windowsComplete = ModulePlatformValidation.WindowsComplete;

        check(ModuleDeliveryProgress.Calculate(new("01", fixtures, new("One", "CORE-01A"), new("Two"),
                new("Three"))) == new ModuleDeliverySummary("01", 1, 3, 33, ModuleDeliveryState.Partial, fixtures),
            "Delivery progress floors percentage over explicit criteria");
        check(ModuleDeliveryProgress.Calculate(new("04", windowsPartial, new("One", "WIN-04A"),
                new("Two", "WIN-04A"), new("Three"))) is
            { DeliveredCriteria: 2, TotalCriteria: 3, Percent: 66, State: ModuleDeliveryState.Partial },
            "One task can substantiate distinct criteria and percentages never round up");
        check(ModuleDeliveryProgress.Calculate(new("40", none, new ModuleDeliveryCriterion("One", "REL-4"))) ==
            new ModuleDeliverySummary("40", 1, 1, 100, ModuleDeliveryState.Complete, none),
            "Complete delivery does not imply Windows validation");
        check(ModuleDeliveryProgress.Calculate(new("01", windowsComplete, new ModuleDeliveryCriterion("One"))) ==
            new ModuleDeliverySummary("01", 0, 1, 0, ModuleDeliveryState.NotStarted, windowsComplete),
            "Windows validation does not infer a delivery criterion");
        check(new string?[] { null, "00", "41", "1", " 01", "０１" }.All(id =>
            Rejects(() => ModuleDeliveryProgress.Calculate(new(id!, none, new ModuleDeliveryCriterion("One"))))),
            "Only exact catalog IDs are accepted");
        check(Rejects(() => ModuleDeliveryProgress.Calculate(new("01", (ModulePlatformValidation)99,
                new ModuleDeliveryCriterion("One")))),
            "Unrecognized platform verification statuses fail validation");
        check(Rejects(() => ModuleDeliveryProgress.Calculate(new("01", none)))
            && Rejects(() => ModuleDeliveryProgress.Calculate(new("01", none, Criteria: null!)))
            && Rejects(() => ModuleDeliveryProgress.Calculate(new("01", none, Criteria: [null!])))
            && Rejects(() => ModuleDeliveryProgress.Calculate(new("01", none, new ModuleDeliveryCriterion(" \t ")))),
            "Empty, null or blank criteria cannot create a denominator");
        check(Rejects(() => ModuleDeliveryProgress.Calculate(new("01", none, new("Same", "TASK-A"),
            new(" same ", "TASK-B")))), "Duplicate criterion titles do not count twice even with different evidence");
        check(new[] { "", "task-1", "TASK 1", "TASK_1", "TASK\n", "-TASK", "TASK-", "TASK--A", "ＴＡＳＫ" }
            .All(task => Rejects(() => ModuleDeliveryProgress.Calculate(new("01", none,
                new ModuleDeliveryCriterion("One", task))))), "Evidence labels are restricted to uppercase ASCII segments");
    }

    private static bool Rejects(Action action)
    {
        try { action(); return false; }
        catch (ArgumentException) { return true; }
    }
}
