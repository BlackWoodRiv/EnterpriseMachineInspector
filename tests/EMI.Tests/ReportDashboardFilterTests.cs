using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using EMI.Domain;
using EMI.Reporting;

internal static class ReportDashboardFilterTests
{
    internal static void Run(Action<bool, string> check)
    {
        const string hostile = "</script><img src=x onerror=alert(1)>";
        const string observation = "private-observation-filter-sentinel";
        var time = DateTimeOffset.UnixEpoch;
        CollectorRun Run(string id, string name, RunStatus status) => new(Guid.NewGuid(), new(id, name),
            time, time, 0, new(status, "Synthetic coverage", [new("entity", "field", observation, "fixture", time)]));
        var report = new ScanReport("0.1.0", "test", Guid.NewGuid(), "fixture-machine", "fixture", time, time,
            RunStatus.Partial, [Run("01", "Overview " + hostile, RunStatus.Success),
                Run("02", "Application fixture", RunStatus.AccessDenied)]);

        string Render(ScanReport value)
        {
            var directory = Directory.CreateTempSubdirectory("emi-dashboard-filter-");
            try
            {
                ReportWriter.Write(value, directory);
                check(ReportValidator.Validate(directory).Valid, "Dashboard filters: HTML is covered by bundle integrity");
                return File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            }
            finally
            {
                directory.Delete(recursive: true);
            }
        }

        string html = Render(report);
        string empty = Render(report with { Runs = [] });
        var scripts = Regex.Matches(html, "<script>(?<body>.*?)</script>", RegexOptions.Singleline);
        string script = scripts.Count == 1 ? scripts[0].Groups["body"].Value : "";
        string expectedHash = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(script)));
        check(scripts.Count == 1 && html.Contains($"script-src 'sha256-{expectedHash}'") &&
            !html.Contains("unsafe-inline") && html.Contains("default-src 'none'"),
            "Dashboard filters: exactly one hashed static script and offline CSP");
        var emptyScript = Regex.Match(empty, "<script>(?<body>.*?)</script>", RegexOptions.Singleline);
        check(emptyScript.Success && emptyScript.Groups["body"].Value == script &&
            !script.Contains("innerHTML") && !script.Contains(observation) && !script.Contains("Overview") &&
            html.Contains("&lt;/script&gt;&lt;img") && !html.Contains(hostile),
            "Dashboard filters: code is independent of evidence, and inspected titles remain escaped text");
        check(html.Contains("id=\"module-filters\" class=\"module-filters\" hidden") &&
            html.Contains("id=\"module-query\" type=\"search\"") &&
            html.Contains("id=\"module-status\"") && html.Contains("id=\"module-reset\" type=\"button\"") &&
            html.Contains("role=\"status\" aria-live=\"polite\" aria-atomic=\"true\""),
            "Dashboard filters: labels, hidden progressive controls and live feedback rendered");
        check(html.Contains("<li data-status=\"Success\"><a href=\"#module-1\">") &&
            html.Contains("<li data-status=\"AccessDenied\"><a href=\"#module-2\">") &&
            html.Contains("<span class=\"module-id\"><bdi dir=\"auto\">01</bdi></span>") &&
            html.Contains("<span class=\"module-name\"><bdi dir=\"auto\">Overview ") &&
            html.Contains("<details class=\"module\"><summary id=\"module-1\" tabindex=\"0\">") &&
            html.Contains("<details class=\"module\"><summary id=\"module-2\" tabindex=\"0\">") &&
            !empty.Contains("id=\"module-filters\""),
            "Dashboard filters: no-JS and empty bundles retain sensible defaults");
        check(html.Contains("@media screen{.filter-excluded") &&
            html.Contains("Printing ignores filters, but only open sections include observation detail."),
            "Dashboard filters: screen filtering does not conceal printable modules");
    }
}
