using System.Globalization;
using EMI.Application;

internal static class ModuleProgressMenu
{
    // Return false for EOF so the outer menu does not ask for a second terminal read.
    internal static bool Show()
    {
        var ledger = ModuleProgressLedger.All.ToDictionary(definition => definition.Id, StringComparer.Ordinal);
        var modules = Catalog.All.ToDictionary(module => module.Id, StringComparer.Ordinal);
        var summaries = ledger.Values.Select(ModuleDeliveryProgress.Calculate)
            .ToDictionary(progress => progress.Id, StringComparer.Ordinal);
        int complete = summaries.Values.Count(progress => progress.State == ModuleDeliveryState.Complete);
        int partial = summaries.Values.Count(progress => progress.State == ModuleDeliveryState.Partial);
        int notStarted = summaries.Count - complete - partial;
        Console.WriteLine("""

            MODULE DELIVERY PROGRESS | Master Plan
            Delivery = verified criteria / listed criteria; Windows validation is separate.
            This build's implementation evidence is not a scan of this machine or a release sign-off.
            """);
        Console.WriteLine(FormattableString.Invariant(
            $"Modules: {complete} complete, {partial} partial, {notStarted} not started."));
        Console.WriteLine("""

            ID  Module                         Phase    Delivery    Validation
            --  -----------------------------  -------  ----------  ----------------
            """);
        foreach (var module in Catalog.All)
        {
            var progress = summaries[module.Id];
            Console.WriteLine(FormattableString.Invariant(
                $"{module.Id}  {module.Name,-29}  {Phase(module.Id),-7}  {Delivery(progress),-10}  {Validation(progress.Validation)}"));
        }

        while (true)
        {
            Console.Write("Module ID for evidence (blank to go back): ");
            string? id = Console.ReadLine()?.Trim();
            if (id is null)
                return false;
            if (id.Length == 0)
                return true;
            if (!modules.TryGetValue(id, out var selected))
            {
                Console.WriteLine("Enter a two-digit module ID from 01 to 40.");
                continue;
            }

            var definition = ledger[id];
            var progress = summaries[id];
            Console.WriteLine();
            Console.WriteLine($"{id}  {selected.Name}");
            Console.WriteLine($"Phase: {Phase(id)}");
            Console.WriteLine(FormattableString.Invariant(
                $"Delivery: {progress.Percent}% ({progress.DeliveredCriteria}/{progress.TotalCriteria} criteria)"));
            Console.WriteLine($"Implementation state: {State(progress.State)}");
            Console.WriteLine($"Windows validation: {Validation(progress.Validation)}");
            if (id == "19")
                Console.WriteLine("Opt-in data drive inspection: use menu option 7 (metadata only; Windows volume excluded).");
            Console.WriteLine("Verified criteria");
            if (progress.DeliveredCriteria == 0)
                Console.WriteLine("  (None recorded.)");
            foreach (var criterion in definition.Criteria.Where(item => item.EvidenceTask is not null))
                Console.WriteLine($"  - [{criterion.EvidenceTask}] {criterion.Title}");
            Console.WriteLine("Open criteria");
            if (progress.DeliveredCriteria == progress.TotalCriteria)
                Console.WriteLine("  (None listed.)");
            foreach (var criterion in definition.Criteria.Where(item => item.EvidenceTask is null))
                Console.WriteLine($"  - {criterion.Title}");
            Console.WriteLine();
        }
    }

    private static string Delivery(ModuleDeliverySummary progress) => string.Create(CultureInfo.InvariantCulture,
        $"{progress.Percent}% ({progress.DeliveredCriteria}/{progress.TotalCriteria})");

    private static string State(ModuleDeliveryState state) => state switch
    {
        ModuleDeliveryState.NotStarted => "Not started",
        ModuleDeliveryState.Partial => "Partial",
        ModuleDeliveryState.Complete => "Complete",
        _ => throw new ArgumentOutOfRangeException(nameof(state))
    };

    private static string Validation(ModulePlatformValidation validation) => validation switch
    {
        ModulePlatformValidation.NotVerified => "Not verified",
        ModulePlatformValidation.PortableFixtures => "Portable only",
        ModulePlatformValidation.WindowsPartial => "Windows partial",
        ModulePlatformValidation.WindowsComplete => "Windows complete",
        _ => throw new ArgumentOutOfRangeException(nameof(validation))
    };

    // Module-to-phase coverage in Master Plan section 12; module 15 has two listed phases.
    private static string Phase(string id) => id switch
    {
        "01" => "P02",
        "02" or "03" or "04" or "31" or "38" => "P03",
        "05" or "22" or "25" => "P04",
        "06" or "07" or "24" or "27" => "P05",
        "08" or "09" or "20" or "21" or "23" or "26" or "37" => "P06",
        "10" => "P07",
        "11" => "P08",
        "12" or "13" => "P09",
        "14" => "P10",
        "15" => "P09/P10",
        "16" or "17" or "18" => "P11",
        "19" or "28" or "29" or "30" => "P12",
        "32" or "33" or "34" or "35" or "40" => "P13",
        "36" or "39" => "P14",
        _ => throw new ArgumentOutOfRangeException(nameof(id))
    };
}
