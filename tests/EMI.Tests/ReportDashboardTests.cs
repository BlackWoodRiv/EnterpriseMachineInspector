using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using EMI.Domain;
using EMI.Reporting;

internal static class ReportDashboardTests
{
    internal static void Run(Action<bool, string> check)
    {
        var time = new DateTimeOffset(2026, 12, 9, 8, 15, 0, TimeSpan.FromHours(2));
        var hostile = "<script>alert(1)</script>";
        var mixedText = "گزارش نمونه / Example " + new string('x', 180);
        var runs = new[]
        {
            Run("01", "System overview", new(RunStatus.Success, "Three observed fixture values.",
            [
                new("host", "Mixed label", mixedText, "System fixture", time,
                    Classification: DataClassification.Restricted),
                new("host", "Escaping", hostile, "Synthetic fixture", time),
                new("host", "Count", 100L, "Synthetic fixture", time, "bytes")
            ])),
            Run("02", "Application fixture", new(RunStatus.Partial, "One source is unavailable.",
            [
                new("application", "Version", null, "Synthetic fixture", time, ValueStatus: "NotAccessible")
            ])),
            Run("03", "Restricted input", new(RunStatus.AccessDenied, "Read permission missing.", [], "FixtureDenied")),
            Run("04", "Pending module", new(RunStatus.NotSupported, "No collector installed.", []))
        };
        var report = new ScanReport("0.1.0", "test", Guid.NewGuid(), "fixture-machine", "Fixture / نمونه",
            time, time, RunStatus.Partial, runs);
        var directory = Directory.CreateTempSubdirectory("emi-dashboard-");
        var empty = Directory.CreateTempSubdirectory("emi-dashboard-empty-");
        var findings = Directory.CreateTempSubdirectory("emi-dashboard-findings-");
        var data = Directory.CreateTempSubdirectory("emi-dashboard-data-");
        try
        {
            ReportWriter.Write(report, directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            check(html.Contains("Classification: Restricted") &&
                html.Contains("<dt>Recorded modules</dt><dd>4</dd>") &&
                html.Contains("<dt>Success</dt><dd>1</dd>") &&
                html.Contains("<dt>Partial</dt><dd>1</dd>") &&
                html.Contains("<dt>AccessDenied</dt><dd>1</dd>") &&
                html.Contains("<dt>NotSupported</dt><dd>1</dd>") &&
                html.Contains("<dt>Failed</dt><dd>0</dd>"), "Dashboard: canonical classification and status counts");
            check(html.Contains("class=\"skip-link\" href=\"#report-main\"") &&
                html.Contains("<main id=\"report-main\"") && html.Contains("aria-labelledby=\"navigation-heading\"") &&
                Enumerable.Range(1, runs.Length).All(i => html.Contains($"href=\"#module-{i}\"") &&
                    html.Contains($"<details class=\"module\"><summary id=\"module-{i}\" tabindex=\"0\">")) &&
                Regex.Matches(html, "<details[^>]*>").Count == runs.Length &&
                Regex.Matches(html, "Back to module navigation").Count == runs.Length + 1,
                "Dashboard: keyboard skip and native jump targets leave every disclosure initially closed");
            check(html.Contains("aria-label=\"Report sections\"") &&
                html.Contains("href=\"#execution-coverage\" aria-describedby=\"execution-coverage-scope\">Execution coverage") &&
                html.Contains("href=\"#findings-heading\" aria-describedby=\"findings-availability-note\">Findings availability") &&
                html.Contains("id=\"execution-coverage\" tabindex=\"-1\" aria-describedby=\"execution-coverage-scope\"") &&
                html.Contains("id=\"findings-heading\" tabindex=\"-1\" aria-describedby=\"findings-availability-note\"") &&
                html.Contains("Modules absent from this report are not counted. Missing, denied, or unsupported evidence is not a finding.") &&
                Regex.Matches(html, "id=\"execution-coverage-scope\"").Count == 1 &&
                Regex.Matches(html, "id=\"findings-availability-note\"").Count == 1 &&
                html.Contains("This inventory report does not evaluate findings, severity, or compliance."),
                "Dashboard: findings availability is separate from execution coverage and makes no health claim");
            check(html.Contains("<bdi dir=\"auto\">") && html.Contains("Example ") &&
                html.Contains("&lt;script&gt;") && !html.Contains(hostile),
                "Dashboard: untrusted mixed-direction content is isolated and escaped, never executable");
            check(html.Contains("<caption id=\"evidence-caption-1\">Recorded observations</caption>") && html.Contains("<th scope=\"col\">Value</th>") &&
                html.Contains("tabindex=\"0\" role=\"region\" aria-labelledby=\"evidence-caption-1 module-1\"") && html.Contains("NotAccessible") &&
                html.Contains("<th scope=\"col\">Value status</th>") && html.Contains("<th scope=\"col\">Source and provenance</th>") &&
                html.Contains("FixtureDenied") && html.Contains("datetime=\"2026-12-09T06:15:00.0000000+00:00\""),
                "Dashboard: observations show provenance, UTC, and unavailable evidence explicitly");
            var style = Regex.Match(html, "<style>(?<body>.*?)</style>", RegexOptions.Singleline);
            string cssHash = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(style.Groups["body"].Value)));
            check(style.Success && html.Contains("default-src 'none'; base-uri 'none'; form-action 'none'") &&
                html.Contains($"style-src 'sha256-{cssHash}'") && !html.Contains("unsafe-inline") &&
                style.Groups["body"].Value.Contains("@media print"), "Dashboard: offline hashed stylesheet and print declarations");
            using var json = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(directory.FullName, "summary.json")));
            using var manifest = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(directory.FullName, "manifest.json")));
            check(json.RootElement.GetProperty("runs")[0].GetProperty("result").GetProperty("observations")[0]
                .GetProperty("value").GetString() == mixedText &&
                manifest.RootElement.GetProperty("artifacts").GetArrayLength() == 2 &&
                manifest.RootElement.GetProperty("classification").GetString() == "Restricted" &&
                ReportValidator.Validate(directory).Valid, "Dashboard: canonical JSON, hashes, and classification are preserved");

            check(Regex.Matches(html, "class=\"evidence-controls screen-only\" hidden role=\"group\"").Count == 2 &&
                html.Contains("Value status<select id=\"evidence-status-1\" aria-controls=\"evidence-table-1\">") &&
                html.Contains("<option value=\"NotAccessible\">NotAccessible</option>") &&
                html.Contains("<tr data-value-status=\"NotAccessible\">") &&
                html.Contains("<span class=\"value-unavailable\">Not recorded</span>") &&
                !html.Contains("<button type=\"button\" data-evidence-more>"),
                "Dashboard: compact evidence has accessible local filters and explicit null/status without paging");
            var inference = new Observation("fixture", "inference.T15", "Hash-like envelope; not verified",
                "Bounded configuration inference", time, Unit: "Data handling", ValueStatus: "HashLikeNotVerified",
                EvidenceType: "Inferred", Classification: DataClassification.Restricted);
            var unverifiedInput = inference with { Unit = "Fixture <script>", ValueStatus = "x<bad>" };
            var basis = inference with { Field = "inferenceBasis.T15", Value = "Text rule: matched a <synthetic> envelope shape.",
                ValueStatus = "Present", Unit = null };
            ReportWriter.Write(report with { Runs = [Run("13", "Inference", new(RunStatus.Partial, "Fixture",
                [inference, unverifiedInput, basis]))] }, findings);
            string findingsHtml = File.ReadAllText(Path.Combine(findings.FullName, "index.html"));
            check(!html.Contains("id=\"finding-filters\"", StringComparison.Ordinal) &&
                findingsHtml.Contains("id=\"finding-filters\" class=\"evidence-controls screen-only\" hidden") &&
                findingsHtml.Contains("id=\"finding-count\" class=\"filter-feedback\" role=\"status\" aria-live=\"polite\"") &&
                findingsHtml.Contains("data-finding-category=\"Data handling\" data-finding-evidence=\"HashLikeNotVerified\"") &&
                findingsHtml.Contains("Fixture &lt;script&gt;") && findingsHtml.Contains("x&lt;bad&gt;") &&
                findingsHtml.Contains("How it was inferred") &&
                findingsHtml.Contains("matched a &lt;synthetic&gt; envelope shape") &&
                !findingsHtml.Contains("Fixture <script>") && !findingsHtml.Contains("x<bad>") &&
                ReportValidator.Validate(findings).Valid,
                "Finding controls are conditional, announced, escaped and remain outside the canonical report schema.");
            Observation DataRow(int index, string field, object value) => new(
                $"fileSystem.dataScope.{index}", field, value, "Scoped non-Windows volume metadata", time,
                Classification: DataClassification.Restricted);
            ReportWriter.Write(report with
            {
                Runs = [Run("19", "File system", new(RunStatus.Partial, "Synthetic approved scopes",
                [
                    DataRow(1, "dataInventoryCoverage", "PartialCoverage"), DataRow(1, "entryBudget", 20000),
                    DataRow(1, "depthBudget", 12), DataRow(1, "examinedEntryCount", 20000),
                    DataRow(1, "observedFileCount", 18000), DataRow(1, "observedFolderCount", 2000),
                    DataRow(1, "entryLimitReached", true),
                    DataRow(2, "dataInventoryCoverage", "WindowsVolumeExcluded"),
                    new("other", "dataInventoryCoverage", "PHONY_INVENTORY_CANARY", "Unrelated source", time)
                ]))]
            }, data);
            string dataHtml = File.ReadAllText(Path.Combine(data.FullName, "index.html"));
            string dataPanel = dataHtml.Split("aria-labelledby=\"data-drive-heading\"")[1].Split("</section>")[0];
            check(!html.Contains("id=\"data-drive-heading\"") && dataPanel.Contains("Coverage by selected data root") &&
                dataPanel.Contains("Windows volume excluded") && dataPanel.Contains("Entry cap reached.") &&
                dataPanel.Contains("20000") && dataPanel.Contains("Not recorded") &&
                !dataPanel.Contains("PHONY_INVENTORY_CANARY") && ReportValidator.Validate(data).Valid,
                "Module 19 coverage appears independently without confusing an excluded volume with zero observed files.");
            ReportWriter.Write(report with { Runs = [] }, empty);
            string emptyHtml = File.ReadAllText(Path.Combine(empty.FullName, "index.html"));
            check(emptyHtml.Contains("Classification: Internal") && emptyHtml.Contains("No module results were recorded.") &&
                emptyHtml.Contains("No observation detail is available.") && !emptyHtml.Contains("<details"),
                "Dashboard: empty report is explicit and has no false module rows");
        }
        finally
        {
            directory.Delete(recursive: true);
            empty.Delete(recursive: true);
            findings.Delete(recursive: true);
            data.Delete(recursive: true);
        }

        CollectorRun Run(string id, string name, Collection collection) =>
            new(Guid.NewGuid(), new(id, name), time, time, 0, collection);
    }
}
