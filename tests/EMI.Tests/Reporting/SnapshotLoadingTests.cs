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
        CheckBundleComparison(check, original);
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

    private static void CheckBundleComparison(Action<bool, string> check, ScanReport original)
    {
        var baseline = Directory.CreateTempSubdirectory("emi-compare-baseline-");
        var current = Directory.CreateTempSubdirectory("emi-compare-current-");
        try
        {
            check(SnapshotBundles.Compare(baseline, current, sameMachineConfirmed: false)
                is { Code: "MachineIdentityUnconfirmed", FailedInput: null, Changes: null },
                "Bundle comparison requires confirmation before reading either snapshot");
            check(SnapshotBundles.Compare(baseline, current, sameMachineConfirmed: true)
                is { FailedInput: SnapshotInput.Baseline, Changes: null },
                "An invalid baseline is reported without a comparison");

            ReportWriter.Write(original, baseline);
            check(SnapshotBundles.Compare(baseline, current, sameMachineConfirmed: true)
                is { FailedInput: SnapshotInput.Current, Changes: null },
                "An invalid current bundle is identified separately");

            var first = original.Runs[0];
            var previous = first.Result.Observations[0];
            var revised = original with
            {
                ScanId = Guid.NewGuid(),
                Runs = [first with
                {
                    Result = first.Result with
                    {
                        Observations =
                        [previous with { Value = "10.0.2", Classification = DataClassification.Restricted },
                            .. first.Result.Observations.Skip(1)]
                    }
                }, .. original.Runs.Skip(1)]
            };
            ReportWriter.Write(revised, current);

            var comparison = SnapshotBundles.Compare(baseline, current, sameMachineConfirmed: true);
            check(comparison is { Code: "Eligible", Changes.Classification: DataClassification.Restricted } &&
                comparison.Changes.BaselineScanId == original.ScanId &&
                comparison.Changes.CurrentScanId == revised.ScanId &&
                comparison.Changes.Fields.Any(field => field.Key.Field == "version" &&
                    field.Change == SnapshotFieldChange.Modified),
                "Verified bundle comparison preserves source identities, stable changes, and restricted classification");
            check(!JsonSerializer.Serialize(comparison).Contains("10.0.2", StringComparison.Ordinal),
                "Bundle comparisons report change states without copying observation values");

            check(SnapshotBundles.Compare(baseline, baseline, sameMachineConfirmed: true)
                is { Changes.Classification: DataClassification.Internal },
                "Two internal bundles produce an internal comparison");

            const string otherMachine = "synthetic-other-machine-sentinel";
            var differentMachine = current.CreateSubdirectory("different-machine");
            ReportWriter.Write(revised with
            {
                ScanId = Guid.NewGuid(),
                MachineId = otherMachine,
            }, differentMachine);
            check(ReportValidator.LoadSnapshot(differentMachine) is { Validation.Valid: true, Report: not null } &&
                SnapshotBundles.Compare(baseline, differentMachine, sameMachineConfirmed: false) is
                    { Code: "MachineIdentityUnconfirmed", FailedInput: null, Changes: null },
                "Two valid bundles still require same-machine confirmation before comparison");
            var mismatched = SnapshotBundles.Compare(baseline, differentMachine, sameMachineConfirmed: true);
            check(mismatched is { Code: "MachineIdMismatch", FailedInput: null, Changes: null } &&
                !JsonSerializer.Serialize(mismatched).Contains(otherMachine, StringComparison.Ordinal),
                "Explicit confirmation cannot override a verified identifier mismatch or disclose either identifier");

            var beforeScope = baseline.CreateSubdirectory("narrow-scope");
            var afterScope = current.CreateSubdirectory("different-scope");
            CollectorRun ScopeRun(string module, RunStatus status) => first with
            {
                RunId = Guid.NewGuid(),
                Collector = first.Collector with { Id = module },
                Result = first.Result with { Status = status, Observations = [] }
            };
            var unchanged = ScopeRun("01", RunStatus.Success);
            var omitted = ScopeRun("03", RunStatus.AccessDenied);
            var added = ScopeRun("04", RunStatus.Skipped);
            ReportWriter.Write(original with { Status = RunStatus.Partial, Runs = [unchanged, omitted] }, beforeScope);
            ReportWriter.Write(revised with { Status = RunStatus.Partial, Runs = [added, unchanged] }, afterScope);

            var verifiedBefore = ReportValidator.LoadSnapshot(beforeScope);
            var verifiedAfter = ReportValidator.LoadSnapshot(afterScope);
            check(verifiedBefore.Validation.Valid && verifiedAfter.Validation.Valid &&
                SnapshotBundles.Compare(beforeScope, afterScope, sameMachineConfirmed: true) is
                    { Code: "PlannedScopeMismatch", Changes: null } &&
                SnapshotBundles.Compare(beforeScope, afterScope, sameMachineConfirmed: false) is
                    { Code: "MachineIdentityUnconfirmed", Changes: null },
                "Adding and omitting modules makes verified field comparisons ineligible even with confirmed identity");
            var coverage = SnapshotCoverageTransitions.TrySummarize(
                verifiedBefore.Report!.Runs, verifiedAfter.Report!.Runs);
            check(coverage is { ComparedModules: 1, BaselineOnly: 1, CurrentOnly: 1 } &&
                coverage.Counts.Contains(new SnapshotCoverageTransitionCount(RunStatus.AccessDenied, null, 1)) &&
                coverage.Counts.Contains(new SnapshotCoverageTransitionCount(null, RunStatus.Skipped, 1)),
                "Independent coverage aggregation distinguishes omitted runs from observed denied or skipped states");
        }
        finally
        {
            baseline.Delete(recursive: true);
            current.Delete(recursive: true);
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
