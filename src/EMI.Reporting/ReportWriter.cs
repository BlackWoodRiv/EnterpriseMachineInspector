using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using EMI.Domain;

namespace EMI.Reporting;

public static class ReportWriter
{
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    // The caller supplies a new, empty, access-controlled directory.
    public static void Write(ScanReport report, DirectoryInfo directory)
    {
        string classification = report.Runs.Any(run => run.Result.Observations.Any(
            observation => observation.Classification == DataClassification.Restricted))
            ? DataClassification.Restricted
            : DataClassification.Internal;
        var artifacts = new Dictionary<string, byte[]>
        {
            ["summary.json"] = JsonSerializer.SerializeToUtf8Bytes(report, Json),
            ["index.html"] = Encoding.UTF8.GetBytes(RenderHtml(report, classification))
        };
        var checksums = new StringBuilder();
        var entries = artifacts.Select(artifact =>
        {
            string sha256 = Convert.ToHexStringLower(SHA256.HashData(artifact.Value));
            checksums.Append(sha256).Append("  ").Append(artifact.Key).Append('\n');
            return new { path = artifact.Key, sizeBytes = artifact.Value.Length, sha256, classification };
        }).ToArray();

        foreach (var artifact in artifacts)
            WriteAtomic(directory, artifact.Key, artifact.Value);
        WriteAtomic(directory, "checksums.sha256", Encoding.UTF8.GetBytes(checksums.ToString()));
        WriteAtomic(directory, "manifest.json", JsonSerializer.SerializeToUtf8Bytes(new
        {
            report.SchemaVersion, report.ToolVersion, report.ScanId, report.MachineId, report.Profile,
            report.Status, classification, generatedAtUtc = DateTimeOffset.UtcNow, artifacts = entries
        }, Json));
    }

    private static void WriteAtomic(DirectoryInfo directory, string name, byte[] bytes)
    {
        string temporary = Path.Combine(directory.FullName, $".{name}.{Guid.NewGuid():N}.tmp");
        using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            stream.Write(bytes);
            stream.Flush(flushToDisk: true);
        }
        File.Move(temporary, Path.Combine(directory.FullName, name));
    }

    private static string RenderHtml(ScanReport report, string classification)
    {
        static string Html(string? value) => WebUtility.HtmlEncode(value ?? string.Empty);
        var page = new StringBuilder("""
            <!doctype html>
            <html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
            <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
            <title>Enterprise Machine Inspector</title>
            <style>
            body{font:1rem system-ui,sans-serif;max-width:76rem;margin:auto;padding:2rem;color:#17233a;background:#f8fafc}
            h2{margin-bottom:.4rem} details{border-top:1px solid #9cadc4;padding:.8rem 0} summary{cursor:pointer}
            table{width:100%;border-collapse:collapse;overflow-wrap:anywhere} td,th{padding:.4rem;text-align:left;border-bottom:1px solid #ccd5e2}
            .table{overflow:auto}
            </style></head><body><main><h1>Enterprise Machine Inspector</h1>
            """);
        page.Append("<p>Profile ").Append(Html(report.Profile)).Append(" · ").Append(report.Status)
            .Append(" · ").Append(report.CompletedAtUtc.ToString("O", CultureInfo.InvariantCulture)).Append("</p>");
        page.Append("<p>Classification: ").Append(Html(classification)).Append("</p>");
        foreach (var run in report.Runs)
        {
            page.Append("<details><summary>").Append(Html(run.Collector.Id)).Append(" · ")
                .Append(Html(run.Collector.Name)).Append(" · ").Append(run.Result.Status)
                .Append("</summary><p>").Append(Html(run.Result.Coverage)).Append("</p>");
            if (run.Result.Observations.Count > 0)
            {
                page.Append("<div class=\"table\"><table><thead><tr><th>Entity</th><th>Field</th><th>Value</th><th>Source</th></tr></thead><tbody>");
                foreach (var observation in run.Result.Observations)
                    page.Append("<tr><td>").Append(Html(observation.Entity)).Append("</td><td>")
                        .Append(Html(observation.Field)).Append("</td><td>")
                        .Append(Html(observation.Value is null ? observation.ValueStatus :
                            Convert.ToString(observation.Value, CultureInfo.InvariantCulture))).Append(' ')
                        .Append(Html(observation.Unit)).Append("</td><td>").Append(Html(observation.Source)).Append("</td></tr>");
                page.Append("</tbody></table></div>");
            }
            page.Append("</details>");
        }
        return page.Append("</main></body></html>").ToString();
    }
}
