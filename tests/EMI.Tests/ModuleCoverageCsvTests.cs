using EMI.Domain;
using EMI.Reporting;

internal static class ModuleCoverageCsvTests
{
    internal static void Run(Action<bool, string> check)
    {
        static CollectorRun MakeRun(string id, RunStatus status) => new(Guid.Empty,
            new(id, "PRIVATE_COLLECTOR"), DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch, 0,
            new(status, "PRIVATE_COVERAGE", [new("PRIVATE_ENTITY", "PRIVATE_FIELD", "PRIVATE_VALUE",
                "PRIVATE_SOURCE", DateTimeOffset.UnixEpoch)]));

        static ScanReport MakeReport(params CollectorRun[] runs) => new("0.1.0", "test", Guid.Empty, "PRIVATE_MACHINE",
            "PRIVATE_PROFILE", DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch, RunStatus.Partial, runs);

        check(ModuleCoverageCsv.TryRender(MakeReport(MakeRun("40", RunStatus.NotSupported),
            MakeRun("02", RunStatus.AccessDenied), MakeRun("01", RunStatus.Success))) ==
            "module_id,status\n01,Success\n02,AccessDenied\n40,NotSupported\n",
            "Module CSV: sort, LF, and only the two projected columns");
        check(ModuleCoverageCsv.TryRender(MakeReport()) == "module_id,status\n",
            "Module CSV: empty input is header only");
        check(ModuleCoverageCsv.TryRender(MakeReport(MakeRun("01", RunStatus.Success),
            MakeRun("01", RunStatus.Success))) is null, "Module CSV: duplicate evidence is rejected");
        check(new[] { "00", "41", "01\n", "=2", "０２" }.All(id =>
            ModuleCoverageCsv.TryRender(MakeReport(MakeRun(id, RunStatus.Success))) is null),
            "Module CSV: non-catalog and unsafe labels are rejected");
        check(ModuleCoverageCsv.TryRender(MakeReport(MakeRun("01", (RunStatus)100))) is null,
            "Module CSV: undefined status is rejected");
    }
}
