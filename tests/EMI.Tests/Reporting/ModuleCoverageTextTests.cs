using EMI.Domain;
using EMI.Reporting;

internal static class ModuleCoverageTextTests
{
    internal static void Run(Action<bool, string> check)
    {
        static CollectorRun Run(string id, RunStatus status) => new(Guid.Empty,
            new(id, "PRIVATE_COLLECTOR"), DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch, 0,
            new(status, "PRIVATE_COVERAGE", [new("PRIVATE_ENTITY", "PRIVATE_FIELD", "PRIVATE_VALUE",
                "PRIVATE_SOURCE", DateTimeOffset.UnixEpoch)]));
        static ScanReport Report(params CollectorRun[] runs) => new("0.1.0", "test", Guid.Empty, "PRIVATE_MACHINE",
            "PRIVATE_PROFILE", DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch, RunStatus.Partial, runs);

        const string header = "Module  Status\n------  ------\n";
        var denied = Run("02", RunStatus.AccessDenied);
        var unsupported = Run("40", RunStatus.NotSupported);
        var success = Run("01", RunStatus.Success);
        check(ModuleCoverageText.TryRender(Report(unsupported, denied, success)) ==
            header + "01      Success\n02      AccessDenied\n40      NotSupported\n",
            "Module text: aligned, ordinal and only status facts appear");
        check(ModuleCoverageText.TryRender(Report(unsupported, denied, success)) ==
            ModuleCoverageText.TryRender(Report(success, unsupported, denied)), "Module text: input order is immaterial");
        check(ModuleCoverageText.TryRender(Report()) == header, "Module text: no implicit catalog entries");
        check(ModuleCoverageText.TryRender(Report(success, success)) is null, "Module text: duplicate runs are invalid");
        check(new[] { "00", "41", "01\r", "０２", "0\x1b" }.All(id =>
            ModuleCoverageText.TryRender(Report(Run(id, RunStatus.Success))) is null),
            "Module text: malformed, control-character and non-catalog IDs are invalid");
        check(ModuleCoverageText.TryRender(Report(Run("01", (RunStatus)100))) is null,
            "Module text: undefined status is invalid");
        check(ModuleCoverageText.TryRender(Report((CollectorRun)null!)) is null &&
            ModuleCoverageText.TryRender(Report(success with { Result = null! })) is null,
            "Module text: malformed run and result are rejected safely");
        check(ModuleCoverageText.TryRender(Report(Enumerable.Repeat(success, 41).ToArray())) is null,
            "Module text: more than the catalog bound is invalid");
    }
}
