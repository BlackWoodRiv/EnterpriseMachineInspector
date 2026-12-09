using System.Text.Json;
using EMI.Domain;
using EMI.Reporting;

internal static class ModuleCoverageJsonLinesTests
{
    internal static void Run(Action<bool, string> check)
    {
        static CollectorRun Run(string id, RunStatus status) => new(Guid.Empty,
            new(id, "PRIVATE_COLLECTOR"), DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch, 0,
            new(status, "PRIVATE_COVERAGE", [new("PRIVATE_ENTITY", "PRIVATE_FIELD", "PRIVATE_VALUE",
                "PRIVATE_SOURCE", DateTimeOffset.UnixEpoch)]));
        static ScanReport Report(params CollectorRun[] runs) => new("0.1.0", "test", Guid.Empty, "PRIVATE_MACHINE",
            "PRIVATE_PROFILE", DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch, RunStatus.Partial, runs);

        var denied = Run("02", RunStatus.AccessDenied);
        var success = Run("01", RunStatus.Success);
        string? text = ModuleCoverageJsonLines.TryRender(Report(denied, success));
        check(text == "{\"moduleId\":\"01\",\"status\":\"Success\"}\n" +
            "{\"moduleId\":\"02\",\"status\":\"AccessDenied\"}\n",
            "Coverage NDJSON: exact compact shape, LF and ordinal ID ordering");
        check(text == ModuleCoverageJsonLines.TryRender(Report(success, denied)),
            "Coverage NDJSON: input order cannot affect output");
        string[] lines = text?.Split('\n', StringSplitOptions.RemoveEmptyEntries) ?? [];
        check(lines.Length == 2 && lines.All(line =>
        {
            using var item = JsonDocument.Parse(line);
            var row = item.RootElement;
            return row.EnumerateObject().Count() == 2 &&
                row.GetProperty("moduleId").ValueKind == JsonValueKind.String &&
                row.GetProperty("status").ValueKind == JsonValueKind.String;
        }), "Coverage NDJSON: each row is an independently parseable object with only two fields");
        check(ModuleCoverageJsonLines.TryRender(Report()) == "",
            "Coverage NDJSON: empty result has no implicit rows");
        check(new[] { "00", "41", "01\r", "０２", "0\"\n" }.All(id =>
            ModuleCoverageJsonLines.TryRender(Report(Run(id, RunStatus.Success))) is null),
            "Coverage NDJSON: malformed and unsafe catalog IDs are rejected");
        check(ModuleCoverageJsonLines.TryRender(Report(success, success)) is null &&
            ModuleCoverageJsonLines.TryRender(Report(Run("01", (RunStatus)100))) is null,
            "Coverage NDJSON: duplicate and undefined statuses are rejected");
        check(ModuleCoverageJsonLines.TryRender(Report((CollectorRun)null!)) is null &&
            ModuleCoverageJsonLines.TryRender(Report(success with { Result = null! })) is null,
            "Coverage NDJSON: malformed runs and results are rejected");
        var catalog = Enumerable.Range(1, 40).Select(id =>
            Run(id.ToString("D2", System.Globalization.CultureInfo.InvariantCulture), RunStatus.Skipped)).ToArray();
        check(ModuleCoverageJsonLines.TryRender(Report(catalog))?.Count(ch => ch == '\n') == 40 &&
            ModuleCoverageJsonLines.TryRender(Report([.. catalog, success])) is null,
            "Coverage NDJSON: enforce the complete 40-module boundary");
    }
}
