using System.Globalization;
using EMI.Application;

internal static class ModuleProgressLedgerTests
{
    internal static void Run(Action<bool, string> check)
    {
        var definitions = ModuleProgressLedger.All;
        var ids = definitions.Select(definition => definition.Id).ToArray();
        var expectedIds = Enumerable.Range(1, 40)
            .Select(number => number.ToString("D2", CultureInfo.InvariantCulture)).ToArray();
        check(ids.SequenceEqual(expectedIds) && ids.SequenceEqual(Catalog.All.Select(module => module.Id)),
            "The delivery ledger contains every catalog ID exactly once, in numeric order across both halves");
        check(definitions.All(definition => definition.Criteria.Length > 0
            && definition.Criteria.All(criterion => !string.IsNullOrWhiteSpace(criterion.Title))),
            "Every module ledger definition has explicitly scoped nonblank criteria");

        var summaries = definitions.Select(ModuleDeliveryProgress.Calculate).ToArray();
        check(summaries.Select(summary => summary.Id).SequenceEqual(ids),
            "Every curated ledger definition can be calculated without changing module order");
        check(definitions.Zip(summaries).All(pair =>
        {
            int delivered = pair.First.Criteria.Count(criterion => criterion.EvidenceTask is not null);
            int total = pair.First.Criteria.Length;
            return pair.Second.DeliveredCriteria == delivered && pair.Second.TotalCriteria == total
                && pair.Second.Percent == decimal.Floor(100m * delivered / total);
        }), "Delivery counts and integer floor percentages are derived from each module's criteria");
        check(definitions.Zip(summaries).All(pair =>
        {
            var (_, delivered, total, _, state, validation) = pair.Second;
            return state == (delivered == 0 ? ModuleDeliveryState.NotStarted
                    : delivered == total ? ModuleDeliveryState.Complete : ModuleDeliveryState.Partial)
                && Enum.IsDefined(validation) && validation == pair.First.Validation;
        }), "Delivery state follows explicit criteria and never promotes the declared platform validation");

        var hostedScopes = new (string Module, string Evidence)[]
        {
            ("03", "WIN-03F"), ("04", "WIN-04B"), ("09", "WIN-09E2"), ("17", "WIN-17F")
        };
        check(hostedScopes.All(item => definitions.Single(module => module.Id == item.Module) is
                { Validation: ModulePlatformValidation.WindowsPartial } definition &&
                definition.Criteria.Count(criterion => criterion.EvidenceTask == item.Evidence) == 1 &&
                definition.Criteria.Any(criterion => criterion.EvidenceTask is null)),
            "A specific delivered slice and Windows smoke evidence do not promote unfinished collectors to complete");

        var hardware = definitions.Single(item => item.Id == "03");
        var windowsTime = definitions.Single(item => item.Id == "38");
        var sdk = definitions.Single(item => item.Id == "31");
        check(hardware.Criteria.Count(criterion => criterion.EvidenceTask == "WIN-03G") == 1 &&
            windowsTime.Validation == ModulePlatformValidation.WindowsPartial &&
            windowsTime.Criteria.Count(criterion => criterion.EvidenceTask == "WIN-38C") == 1 &&
            windowsTime.Criteria.Any(criterion => criterion.EvidenceTask is null &&
                criterion.Title.Contains("actual synchronization", StringComparison.Ordinal)) &&
            !sdk.Criteria.Any(criterion => criterion.EvidenceTask is "WIN-31C" or "WIN-31D"),
            "Shipped hardware and time slices count without closing synchronization or a fixture-only SDK adapter");

        var portableCompletion = ModuleDeliveryProgress.Calculate(new(
            definitions[0].Id, ModulePlatformValidation.WindowsPartial,
            new ModuleDeliveryCriterion("Synthetic completed criterion", "FIXTURE-01")));
        check(portableCompletion is
            { State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.WindowsPartial },
            "A fully delivered synthetic definition can still have partial Windows validation");

        string firstTitle = definitions[0].Criteria[0].Title;
        definitions[0].Criteria[0] = new("Synthetic caller-side mutation");
        check(ModuleProgressLedger.All[0].Criteria[0].Title == firstTitle,
            "Mutating one caller's criteria snapshot cannot change the static delivery ledger");
    }
}
