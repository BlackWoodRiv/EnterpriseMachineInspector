using System.Net;
using System.Text;
using System.Text.Json;

namespace EMI.Reporting;

public sealed record ProjectReview(string Folder, string Coverage, List<ProjectFile> Files);
public sealed record ProjectFile(string Path, string Status, ProjectFinding[] Findings,
    long? Bytes = null, DateTime? CreatedUtc = null, DateTime? ModifiedUtc = null);
public sealed record ProjectFinding(string Id, string Description, string Basis, string Outcome = "SignalObserved")
{
    private bool Unresolved => Outcome is "AmbiguousDeclaration" or "ExternalDeclaration";
    public string Priority => Unresolved ? "Review" : Id switch
    {
        "X01" or "X03" or "X04" or "X06" or "X13" or "J12" => "High",
        "J23" or "J24" => "Review",
        "J01" or "J02" or "J03" or "J04" or "J05" or "J13" or "J14" or "J19" or "J20"
            or "X05" or "X11" or "X15" or "T13" => "Review",
        _ => "Information"
    };

    public string Recommendation => Unresolved
        ? "Resolve conflicting declarations or verify the approved external source before changing settings."
        : Id switch
    {
        "J21" or "J22" or "X16" or "X17" or "X18" or "T16" or "T17" or "T18" => "Review outdated comments separately from deployed settings.",
        "J23" or "J24" => "Correct the document and rerun analysis before assessing the setting.",
        "X01" => "Disable compilation debugging for production releases.",
        "X03" or "X04" or "J12" => "Return generic errors remotely and keep diagnostics in restricted logs.",
        "X06" => "Disable directory browsing unless explicitly required.",
        "X13" => "Disable production tracing or restrict it to local administrators.",
        "J01" or "J02" or "J03" or "J04" or "J05" => "Review production log levels and exclude sensitive fields.",
        "J13" => "Restrict access to production API documentation.",
        "J14" => "Specify the host names accepted by the deployment.",
        "J19" or "J20" or "X15" or "T13" => "Verify storage manually. A label alone cannot prove plaintext. Use a managed secret store for credentials.",
        "X11" => "Limit stdout diagnostics to troubleshooting and restrict log access.",
        "X05" => "Check that an alternative access audit is enabled.",
        _ => "Compare this declaration with effective deployment settings before changing it."
    };
}

public static partial class ReportWriter
{
    private static void WriteReview(DirectoryInfo directory, ProjectReview review)
    {
        var folder = directory.CreateSubdirectory("InspectedFiles");
        for (int i = 0; i < review.Files.Count; i++)
            WriteAtomic(folder, FormattableString.Invariant($"file-{i + 1:D3}.json"),
                JsonSerializer.SerializeToUtf8Bytes(review.Files[i], Json));
        WriteAtomic(folder, "manifest.json", JsonSerializer.SerializeToUtf8Bytes(new
        {
            review.Folder, review.Coverage,
            files = review.Files.Select((file, i) => new { file.Path, file.Status,
                summary = FormattableString.Invariant($"file-{i + 1:D3}.json") })
        }, Json));
    }

    private static void AppendReview(StringBuilder page, ProjectReview review)
    {
        static string Encode(string value) => WebUtility.HtmlEncode(value);
        page.Append("<h3>Project review</h3><p><bdi dir=\"auto\">").Append(Encode(review.Folder))
            .Append("</bdi> · ").Append(Encode(review.Coverage)).Append(" · Files checked or attempted: ")
            .Append(review.Files.Count).Append("</p><p>Private paths. Review priority assumes production use. InspectedFiles contains finding summaries only, outside the main checksum set.</p>");
        if (review.Files.Count == 0) return;
        OpenGrid(page, "project-review", "Project files and recommended actions",
            ["File", "Path", "Assessment", "Bytes", "Created / modified (UTC)", "Findings", "Summary"]);
        int number = 0;
        foreach (var file in review.Files)
        {
            number++;
            page.Append("<tr><td>").Append(number).Append("</td><td><bdi dir=\"auto\">").Append(Encode(file.Path))
                .Append("</bdi></td><td>").Append(Encode(file.Status)).Append("</td><td>")
                .Append(file.Bytes?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "Unknown")
                .Append("</td><td>").Append(file.CreatedUtc?.ToString("O") ?? "Unknown").Append(" / ")
                .Append(file.ModifiedUtc?.ToString("O") ?? "Unknown").Append("</td><td>");
            if (file.Findings.Length == 0)
                page.Append(file.Status == "Evaluated" ? "No criterion matched" : "No results available");
            else
            {
                page.Append("<details><summary>").Append(file.Findings.Length).Append(" findings</summary>");
                foreach (var finding in file.Findings)
                    page.Append("<p><strong>").Append(Encode(finding.Id)).Append(" · ").Append(finding.Priority)
                        .Append("</strong> ").Append(Encode(finding.Description)).Append(" — ").Append(Encode(finding.Basis))
                        .Append("</p><p>").Append(Encode(finding.Recommendation)).Append("</p>");
                page.Append("</details>");
            }
            page.Append("</td><td>").Append(FormattableString.Invariant($"file-{number:D3}.json")).Append("</td></tr>");
        }
        CloseGrid(page);
    }
}
