using EMI.Domain;
using EMI.Reporting;

internal static class SnapshotModuleCoverageTests
{
    public static void Run(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero);

        CollectorRun Run(string id) =>
            new(Guid.NewGuid(), new CollectorDescriptor(id, $"Fixture {id}"), now, now, 0,
                new Collection(RunStatus.Success, "Complete synthetic fixture", []));

        var os = Run("02");
        var services = Run("09");
        var baseline = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture-machine", "custom",
            now, now, RunStatus.Success, [os, services]);
        var current = baseline with { ScanId = Guid.NewGuid(), Runs = [services, os] };
        var match = SnapshotModuleCoverage.Compare(baseline, current, sameMachineConfirmed: true);
        check(match.Modules.Select(module => module.ModuleId).SequenceEqual(["02", "09"]) &&
            match.Modules.All(module => module.Comparison == ModuleCoverageComparison.Complete),
            "Module coverage is paired by module identifier in baseline order");

        ModuleCoveragePair CompareService(CollectorRun before, CollectorRun after) =>
            SnapshotModuleCoverage.Compare(baseline with { Runs = [os, before] },
                current with { Runs = [after, os] }, sameMachineConfirmed: true).Modules[1];

        foreach (var status in Enum.GetValues<RunStatus>().Where(status => status != RunStatus.Success))
        {
            var limited = services with { Result = services.Result with { Status = status } };
            var pair = CompareService(services, limited);
            check(pair is { BaselineStatus: RunStatus.Success, Comparison: ModuleCoverageComparison.Incomplete } &&
                pair.CurrentStatus == status && CompareService(limited, services).Comparison == ModuleCoverageComparison.Incomplete,
                $"Reported status {status} cannot establish complete coverage on either side");
        }

        check(CompareService(services, services with { Result = services.Result with { ErrorCode = "FixtureLimit" } })
            .Comparison == ModuleCoverageComparison.Incomplete, "An explicit error prevents a complete coverage classification");
        check(CompareService(services, services with { Collector = services.Collector with { Version = "0.2.0" } })
            .Comparison == ModuleCoverageComparison.CollectorVersionMismatch, "Different collector versions are visible");
        check(CompareService(services, services with { Result = services.Result with { Coverage = "Different scope" } })
            .Comparison == ModuleCoverageComparison.CoverageMismatch, "Different reported coverage stays distinct");

        var unconfirmed = SnapshotModuleCoverage.Compare(baseline, current, sameMachineConfirmed: false);
        check(unconfirmed.Compatibility == SnapshotCompatibilityResult.MachineIdentityUnconfirmed &&
            unconfirmed.Modules.Count == 0, "Ineligible snapshots produce no module comparison");
    }
}
