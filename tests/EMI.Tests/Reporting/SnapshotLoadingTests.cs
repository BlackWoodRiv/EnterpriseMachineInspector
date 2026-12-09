using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using EMI.Domain;
using EMI.Reporting;

internal static class SnapshotLoadingTests
{
    public static void Run(Action<bool, string> check, ScanReport original)
    {
        var firstRun = original.Runs[0];
        original = original with
        {
            Runs = [firstRun with
            {
                Result = firstRun.Result with
                {
                    Observations = [new("os", "version", "10.0.1", "Fixture", original.StartedAtUtc),
                        new("os", "firmwareBootMode", null, "Fixture", original.StartedAtUtc, ValueStatus: "Missing")]
                }
            }, .. original.Runs.Skip(1)]
        };
        var folder = Directory.CreateTempSubdirectory("emi-snapshot-");
        try
        {
            ReportWriter.Write(original, folder);
            var baseline = ReportValidator.LoadSnapshot(folder);
            check(baseline.Validation.Valid && baseline.Report is { } report &&
                report.ScanId == original.ScanId &&
                report.Runs[0].Result.Observations[0].Value is JsonElement value && value.GetString() == "10.0.1" &&
                report.Runs[0].Result.Observations[1].Value is null &&
                report.Runs.Select(run => run.Collector.Id).SequenceEqual(original.Runs.Select(run => run.Collector.Id)),
                "Report loader opens the writer's verified snapshot");

            string summaryPath = Path.Combine(folder.FullName, "summary.json");
            var bytes = File.ReadAllBytes(summaryPath);
            File.WriteAllText(summaryPath, "modified summary");
            var tampered = ReportValidator.LoadSnapshot(folder);
            check(!tampered.Validation.Valid && tampered.Report is null,
                "Modified summary bytes are never exposed to the caller");

            RewriteSummary(bytes, folder);
            File.AppendAllText(Path.Combine(folder.FullName, "checksums.sha256"), "unexpected");
            check(ReportValidator.LoadSnapshot(folder) is { Validation.Code: "ChecksumListMismatch", Report: null },
                "Bundle verification completes before a snapshot is returned");

            RewriteSummary(JsonSerializer.SerializeToUtf8Bytes(original with { ScanId = Guid.NewGuid() }, ReportWriter.Json), folder);
            check(ReportValidator.LoadSnapshot(folder) is { Validation.Code: "SnapshotIdentityMismatch", Report: null },
                "A verified summary must agree with the manifest identity");

            var summary = JsonNode.Parse(bytes)!.AsObject();
            summary["status"] = 0;
            RewriteSummary(JsonSerializer.SerializeToUtf8Bytes(summary), folder);
            check(ReportValidator.Validate(folder).Valid &&
                ReportValidator.LoadSnapshot(folder) is { Validation.Code: "InvalidSnapshotSummary", Report: null },
                "Integrity-only validation remains compatible while the loader rejects numeric status values");

            summary = JsonNode.Parse(bytes)!.AsObject();
            summary["runs"]!.AsArray()[0] = null;
            RewriteSummary(JsonSerializer.SerializeToUtf8Bytes(summary), folder);
            check(ReportValidator.LoadSnapshot(folder) is { Validation.Code: "InvalidSnapshotSummary", Report: null },
                "An integrity-consistent null run is rejected as unusable");

            RewriteSummary(new byte[16 * 1024 * 1024 + 1], folder);
            check(ReportValidator.LoadSnapshot(folder) is { Validation.Code: "SnapshotTooLarge", Report: null },
                "Snapshot loading applies a bounded summary size");
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    private static void RewriteSummary(byte[] bytes, DirectoryInfo folder)
    {
        File.WriteAllBytes(Path.Combine(folder.FullName, "summary.json"), bytes);
        string manifestPath = Path.Combine(folder.FullName, "manifest.json");
        var manifest = JsonNode.Parse(File.ReadAllText(manifestPath))!.AsObject();
        var artifacts = manifest["artifacts"]!.AsArray();
        var entry = artifacts.Single(item => item!["path"]!.GetValue<string>() == "summary.json")!;
        entry["sizeBytes"] = bytes.Length;
        entry["sha256"] = Convert.ToHexStringLower(SHA256.HashData(bytes));
        File.WriteAllText(manifestPath, manifest.ToJsonString());
        string checksums = string.Concat(artifacts.Select(item =>
            $"{item!["sha256"]!.GetValue<string>()}  {item["path"]!.GetValue<string>()}\n"));
        File.WriteAllText(Path.Combine(folder.FullName, "checksums.sha256"), checksums);
    }
}
