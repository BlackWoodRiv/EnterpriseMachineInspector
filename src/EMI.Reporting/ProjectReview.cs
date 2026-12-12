using System.Net;
using EMI.Domain;
using System.Text;
using System.Text.Json;

namespace EMI.Reporting;

public sealed record ProjectReview(string Folder, string Coverage, List<ProjectFile> Files);
public sealed record ProjectFile(string Path, string Status, ProjectFinding[] Findings,
    long? Bytes = null, DateTime? CreatedUtc = null, DateTime? ModifiedUtc = null)
{
    [System.Text.Json.Serialization.JsonIgnore]
    public IReadOnlyDictionary<string, string>? ComparableSettings { get; init; }
    public int AvailableRules { get; init; }
}
public sealed record ProjectFinding(string Id, string Description, string Basis, string Outcome = "SignalObserved")
{
    // The filename can suggest a deployment target, but does not prove the effective environment.
    public string EnvironmentHint { get; init; } = "Unknown";
    public ConfigurationEvidenceLocation? Location { get; init; }
    public string LocationStatus => Location is null ? "Unknown" : "Located";

    public static string EnvironmentHintForFile(string name)
    {
        string[] prefixes = ["appsettings.", "web."];
        string[] suffixes = [".json", ".jsonc", ".config"];
        foreach (var prefix in prefixes)
        foreach (var suffix in suffixes)
        {
            if (!name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ||
                !name.EndsWith(suffix, StringComparison.OrdinalIgnoreCase) ||
                name.Length <= prefix.Length + suffix.Length) continue;
            return name[prefix.Length..^suffix.Length].ToUpperInvariant() switch
            {
                "PRODUCTION" or "PROD" or "RELEASE" => "ProductionLike",
                "DEVELOPMENT" or "DEV" or "DEBUG" => "DevelopmentLike",
                "TEST" or "TESTING" or "STAGING" or "QA" or "UAT" => "TestOrStagingLike",
                _ => "Unknown"
            };
        }
        return "Unknown";
    }

    public string Confidence => Outcome switch
    {
        "AmbiguousDeclaration" or "ExternalDeclaration" or "IncompleteDeclaration" => "Unknown",
        "SupplementalEvidence" or "InferredFromStructure" or "PotentiallySensitiveLabel" or "HashLikeNotVerified" => "Low",
        "ProfileMismatch" when Id.StartsWith("VT", StringComparison.Ordinal) => "Low",
        "ProfileMismatch" or "ParseFailure" => "High",
        _ => "Medium"
    };

    private bool Unresolved => Outcome is "AmbiguousDeclaration" or "ExternalDeclaration" or "IncompleteDeclaration";
    public string Priority => Outcome == "Commented" ? "Information" :
        Unresolved || Outcome is "ProfileMismatch" or "SupplementalEvidence" or "ParseFailure" ? "Review" : Id switch
    {
        "X01" or "X03" or "X04" or "X06" or "X13" or "J12" =>
            EnvironmentHint is "DevelopmentLike" or "TestOrStagingLike" ? "Review" : "High",
        "J23" or "J24" => "Review",
        "J01" or "J02" or "J03" or "J04" or "J05" or "J13" or "J14" or "J19" or "J20"
            or "X05" or "X11" or "X15" or "T13" => "Review",
        _ => "Information"
    };

    public string Recommendation => Outcome == "Commented"
        ? "Review comments separately; they do not establish active deployment settings."
        : Outcome == "IncompleteDeclaration" || Outcome == "ParseFailure"
        ? "Correct the document and rerun analysis before assessing the setting."
        : Unresolved
        ? "Resolve conflicting declarations or verify the approved external source before changing settings."
        : Outcome == "SupplementalEvidence" ? "Confirm the source format and whether this fragment is used before changing it."
        : Outcome == "ProfileMismatch" ? "Check the expected type or range against the deployed application schema."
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
    private sealed record OverrideNotice(int Baseline, int Variant, string Setting);

    private static IEnumerable<OverrideNotice> CompareSettings(ProjectReview review)
    {
        // Compare Windows paths consistently even when report fixtures use forward slashes.
        var baselines = new Dictionary<string, List<int>>(StringComparer.OrdinalIgnoreCase);
        var paths = review.Files.Select(f => f.Path.Replace('/', '\\')).ToArray();
        for (int i = 0; i < paths.Length; i++)
        {
            int separator = paths[i].LastIndexOf('\\');
            string name = paths[i][(separator + 1)..];
            if (!name.Equals("appsettings.json", StringComparison.OrdinalIgnoreCase) &&
                !name.Equals("web.config", StringComparison.OrdinalIgnoreCase)) continue;
            string identity = paths[i][..(separator + 1)] + name;
            if (!baselines.TryGetValue(identity, out var matches))
                baselines.Add(identity, matches = []);
            matches.Add(i);
        }

        for (int i = 0; i < review.Files.Count; i++)
        {
            var file = review.Files[i];
            int separator = paths[i].LastIndexOf('\\');
            string name = paths[i][(separator + 1)..];
            if (file.Status != "Evaluated" || file.ComparableSettings is null) continue;
            string? baseName = name.Length > "appsettings..json".Length &&
                name.StartsWith("appsettings.", StringComparison.OrdinalIgnoreCase) &&
                name.EndsWith(".json", StringComparison.OrdinalIgnoreCase) ? "appsettings.json" :
                name.Length > "web..config".Length && name.StartsWith("web.", StringComparison.OrdinalIgnoreCase) &&
                name.EndsWith(".config", StringComparison.OrdinalIgnoreCase) ? "web.config" : null;
            if (baseName is null) continue;
            string identity = paths[i][..(separator + 1)] + baseName;
            // Duplicate baseline records do not establish which declaration should be compared.
            if (!baselines.TryGetValue(identity, out var matches) || matches.Count != 1) continue;
            int baseline = matches[0];
            if (review.Files[baseline].Status != "Evaluated" ||
                review.Files[baseline].ComparableSettings is not { } settings) continue;
            foreach (var (key, value) in file.ComparableSettings)
                if (settings.TryGetValue(key, out var original) && original != value)
                    yield return new(baseline + 1, i + 1, key);
        }
    }

    private static Dictionary<string, string> WriteReview(DirectoryInfo directory, ProjectReview review)
    {
        var hashes = new Dictionary<string, string>();
        var folder = directory.CreateSubdirectory("InspectedFiles");
        var analysis = directory.CreateSubdirectory("Analysis");
        void Save(DirectoryInfo target, string name, object data)
        {
            byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(data, Json);
            WriteAtomic(target, name, bytes);
            hashes.Add(target.Name + "/" + name, Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(bytes)));
        }

        for (int i = 0; i < review.Files.Count; i++)
            Save(folder, FormattableString.Invariant($"file-{i + 1:D3}.json"), review.Files[i]);
        Save(folder, "manifest.json", new
        {
            review.Folder, review.Coverage,
            files = review.Files.Select((file, i) => new { file.Path, file.Status,
                summary = FormattableString.Invariant($"file-{i + 1:D3}.json") })
        });
        Save(analysis, "RuleCoverage.json", review.Files.Select((file, i) => new
        {
            number = i + 1, file.Status, file.AvailableRules, matched = file.Findings.Select(f => f.Id)
        }));
        Save(analysis, "Findings.json", review.Files.Select((file, i) => new { number = i + 1, file.Findings }));
        Save(analysis, "Statistics.json", new
        {
            discovery = review.Coverage, attempted = review.Files.Count,
            evaluated = review.Files.Count(f => f.Status == "Evaluated"),
            byPriority = review.Files.SelectMany(f => f.Findings).GroupBy(f => f.Priority).ToDictionary(g => g.Key, g => g.Count())
        });
        Save(analysis, "SkippedFiles.json", review.Files.Where(f => f.Status != "Evaluated").Select(f => new { f.Path, f.Status }));
        Save(analysis, "CrossFile.json", CompareSettings(review));
        return hashes;
    }

    private static void AppendReview(StringBuilder page, ProjectReview review)
    {
        static string Encode(string value) => WebUtility.HtmlEncode(value);
        page.Append("<h3>Project review</h3><p><bdi dir=\"auto\">").Append(Encode(review.Folder))
            .Append("</bdi> · ").Append(Encode(review.Coverage)).Append(" · Files checked or attempted: ")
            .Append(review.Files.Count).Append("</p><p>Private paths. Priorities are provisional; recognized filenames suggest an environment, not runtime deployment. InspectedFiles and Analysis contain summaries checked against the report manifest.</p>");
        if (review.Files.Count == 0) return;
        int total = review.Files.Sum(f => f.Findings.Length);
        page.Append("<h4>Review priorities</h4><p>Evaluated ").Append(review.Files.Count(f => f.Status == "Evaluated"))
            .Append(" of ").Append(review.Files.Count).Append(" files · ").Append(total).Append(" findings</p>");
        foreach (var priority in new[] { "High", "Review", "Information" })
        {
            int count = review.Files.Sum(f => f.Findings.Count(item => item.Priority == priority));
            page.Append("<p>").Append(priority).Append(" · ").Append(count).Append(" <meter min=\"0\" max=\"")
                .Append(Math.Max(1, total)).Append("\" value=\"").Append(count).Append("\" aria-label=\"")
                .Append(priority).Append(" findings\"></meter></p>");
        }
        var differences = CompareSettings(review).ToArray();
        if (differences.Length > 0)
        {
            OpenGrid(page, "project-overrides", "Different literal declarations in sibling appsettings or web configuration files. Runtime precedence unverified",
                ["Base file", "Variant file", "Setting"]);
            foreach (var item in differences)
                page.Append("<tr><td>").Append(item.Baseline).Append("</td><td>").Append(item.Variant)
                    .Append("</td><td>").Append(Encode(item.Setting)).Append("</td></tr>");
            CloseGrid(page);
        }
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
                    page.Append("<p><strong data-priority=\"").Append(finding.Priority)
                        .Append("\" data-confidence=\"").Append(finding.Confidence)
                        .Append("\" data-outcome=\"").Append(Encode(finding.Outcome)).Append("\">").Append(Encode(finding.Id)).Append(" · ").Append(finding.Priority)
                        .Append(" · ").Append(finding.Confidence).Append(" confidence in evidence</strong> · Environment hint: ").Append(Encode(finding.EnvironmentHint)).Append(" (unverified). ").Append(Encode(finding.Description)).Append(" — ").Append(Encode(finding.Basis))
                        .Append("</p><p>Evidence location: ").Append(finding.Location is { } location
                            ? Encode(FormattableString.Invariant($"Line {location.Line}") +
                                (location.Column is { } column ? FormattableString.Invariant($", column {column} ({location.ColumnUnit ?? "Unknown"})") : ""))
                            : "Unknown").Append(".</p><p>").Append(Encode(finding.Recommendation)).Append("</p>");
                page.Append("</details>");
            }
            page.Append("</td><td>").Append(FormattableString.Invariant($"file-{number:D3}.json")).Append("</td></tr>");
        }
        CloseGrid(page);
    }
}
