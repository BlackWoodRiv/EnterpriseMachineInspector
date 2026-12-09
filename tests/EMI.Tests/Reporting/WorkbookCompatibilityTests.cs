using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using EMI.Domain;
using EMI.Reporting;

internal static class WorkbookCompatibilityTests
{
    internal static void Run(Action<bool, string> check)
    {
        const string filename = "module-coverage.xlsx";
        var time = DateTimeOffset.UnixEpoch;
        var scanId = Guid.Parse("da372026-7c28-4a2d-b2f6-8caeeac66dff");
        const string machineId = "synthetic-legacy-machine-marker";
        const string observationValue = "synthetic-legacy-observation-marker";
        var original = new ScanReport("0.1.0", "test", scanId, machineId, "quick", time, time, RunStatus.Success,
        [
            new(Guid.Parse("402eb60a-b23b-4cdf-ac3c-3bab0d32c392"), new("01", "Synthetic collector"), time, time,
                0, new(RunStatus.Success, "Synthetic evidence",
                [
                    new("entity", "field", observationValue, "Legacy fixture", time,
                        Classification: DataClassification.Restricted)
                ]))
        ]);
        var legacy = Directory.CreateTempSubdirectory("emi-legacy-workbook-");
        var export = Directory.CreateTempSubdirectory("emi-separate-workbook-");
        try
        {
            // Assemble legacy artifacts without invoking the current dashboard writer.
            byte[] summary = JsonSerializer.SerializeToUtf8Bytes(original, ReportWriter.Json);
            byte[] oldHtml = Encoding.UTF8.GetBytes("""
                <!doctype html>
                <html><title>Synthetic legacy report</title><body>Prior simple report format.</body></html>
                """);
            var oldFiles = new Dictionary<string, byte[]>
            {
                ["summary.json"] = summary,
                ["index.html"] = oldHtml
            };
            var oldArtifacts = oldFiles.Select(file => new
            {
                path = file.Key, sizeBytes = file.Value.Length, sha256 = Hash(file.Value),
            }).ToArray();
            oldFiles.Add("manifest.json", JsonSerializer.SerializeToUtf8Bytes(new
            {
                original.SchemaVersion, original.ScanId, original.MachineId, original.Profile,
                Classification = DataClassification.Restricted, Artifacts = oldArtifacts
            }, ReportWriter.Json));
            oldFiles.Add("checksums.sha256", Encoding.ASCII.GetBytes(string.Concat(
                oldArtifacts.Select(artifact => $"{artifact.sha256}  {artifact.path}\n"))));
            foreach (var (name, bytes) in oldFiles)
                File.WriteAllBytes(Path.Combine(legacy.FullName, name), bytes);

            var loaded = ReportValidator.LoadSnapshot(legacy);
            check(loaded.Validation.Valid && loaded.Classification == DataClassification.Restricted &&
                loaded.Report?.ScanId == scanId && ReportReviewSummary.TryCreate(loaded.Report) is not null,
                "Workbook compatibility: a verified two-artifact pre-dashboard report can be reviewed");

            byte[] workbook = ModuleCoverageWorkbook.TryRender(loaded.Report!, loaded.Classification!)!;
            string digest = Hash(workbook);
            // The public review CLI emits this exact closed sidecar shape, with no report identity.
            byte[] workbookManifest = Encoding.UTF8.GetBytes(FormattableString.Invariant($$"""
                {
                  "formatVersion": "1.0",
                  "classification": "Restricted",
                  "artifact": {
                    "path": "{{filename}}",
                    "sizeBytes": {{workbook.Length}},
                    "sha256": "{{digest}}"
                  }
                }
                """));
            byte[] checksum = Encoding.ASCII.GetBytes($"{digest}  {filename}\n");
            File.WriteAllBytes(Path.Combine(export.FullName, filename), workbook);
            File.WriteAllBytes(Path.Combine(export.FullName, "manifest.json"), workbookManifest);
            File.WriteAllBytes(Path.Combine(export.FullName, "checksums.sha256"), checksum);
            check(CoverageWorkbookIntegrity.Validate(workbookManifest, checksum, workbook) is
                { Valid: true, Code: "Valid", Classification: "Restricted" },
                "Workbook compatibility: the separate version-1 sidecars validate the exact workbook bytes");
            check(!ReportValidator.Validate(export).Valid &&
                CoverageWorkbookIntegrity.Validate(oldFiles["manifest.json"], oldFiles["checksums.sha256"], workbook)
                    is { Valid: false, Code: "InvalidManifest", Classification: null },
                "Workbook compatibility: legacy bundle and workbook validators reject the other format");
            check(legacy.EnumerateFiles().Count() == oldFiles.Count && oldFiles.All(file =>
                File.ReadAllBytes(Path.Combine(legacy.FullName, file.Key)).AsSpan().SequenceEqual(file.Value)) &&
                ReportValidator.Validate(legacy).Valid,
                "Workbook compatibility: validation and export leave the four original files byte-for-byte unchanged");

            using var archive = new ZipArchive(new MemoryStream(workbook), ZipArchiveMode.Read);
            string xml = string.Concat(archive.Entries.Where(entry => entry.Name.EndsWith(".xml", StringComparison.Ordinal))
                .Select(entry =>
                {
                    using var reader = new StreamReader(entry.Open());
                    return reader.ReadToEnd();
                }));
            check(xml.Contains("Restricted") && !xml.Contains(machineId) && !xml.Contains(observationValue) &&
                !xml.Contains(scanId.ToString()) && archive.Entries.All(entry =>
                    !entry.FullName.StartsWith("_xmlsignatures/", StringComparison.Ordinal)),
                "Workbook compatibility: separate aggregate workbook carries classification, no source identity or signatures");
        }
        finally
        {
            legacy.Delete(recursive: true);
            export.Delete(recursive: true);
        }
    }

    private static string Hash(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));
}
