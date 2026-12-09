using EMI.Domain;
using EMI.Reporting;

internal static class SnapshotCompatibilityTests
{
    public static void Run(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero);

        CollectorRun Run(string id, RunStatus status) =>
            new(Guid.NewGuid(), new CollectorDescriptor(id, $"Fixture {id}"), now, now, 0,
                new Collection(status, "Synthetic fixture scope", []));

        var os = Run("02", RunStatus.Success);
        var services = Run("09", RunStatus.Success);
        var baseline = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture-machine", "custom",
            now, now, RunStatus.Success, [os, services]);
        var current = baseline with { ScanId = Guid.NewGuid(), Runs = [services, os] };

        void Expect(SnapshotCompatibilityResult expected, ScanReport candidate, string message,
            bool sameMachineConfirmed = true) =>
            check(SnapshotCompatibility.Check(baseline, candidate, sameMachineConfirmed) == expected, message);

        Expect(SnapshotCompatibilityResult.Eligible, current, "Plan order does not affect compatibility");
        Expect(SnapshotCompatibilityResult.Eligible,
            current with { Status = RunStatus.Partial, Runs = [Run("09", RunStatus.AccessDenied), os] },
            "A denied collector remains in the plan for downstream coverage assessment");
        Expect(SnapshotCompatibilityResult.UnsupportedSchema, current with { SchemaVersion = "1.0.0" },
            "Unsupported report schema is rejected");
        Expect(SnapshotCompatibilityResult.MachineIdMismatch, current with { MachineId = "other-fixture" },
            "Different machine identifiers are rejected");
        Expect(SnapshotCompatibilityResult.MachineIdentityUnconfirmed, current,
            "Matching identifiers require independent machine confirmation", sameMachineConfirmed: false);
        Expect(SnapshotCompatibilityResult.PlannedScopeMismatch, current with { Profile = "quick" },
            "Different profiles are rejected");
        Expect(SnapshotCompatibilityResult.PlannedScopeMismatch, current with { Runs = [services] },
            "A narrowed module selection is rejected");
        Expect(SnapshotCompatibilityResult.InvalidModulePlan, current with { Runs = [os, os, services] },
            "Duplicate module entries cannot establish a valid plan");
        Expect(SnapshotCompatibilityResult.InvalidModulePlan, current with { Runs = [] },
            "An empty module plan is invalid");
        Expect(SnapshotCompatibilityResult.InvalidModulePlan, current with { Runs = [Run("", RunStatus.Success)] },
            "A blank module identifier is invalid");
    }
}
