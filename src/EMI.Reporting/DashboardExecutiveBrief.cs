using System.Globalization;
using System.Text;
using EMI.Domain;

namespace EMI.Reporting;

public static partial class ReportWriter
{
    private static void AppendExecutiveBrief(StringBuilder page, ScanReport report, Observation[] findings)
    {
        static string Number(int value) => value.ToString(CultureInfo.InvariantCulture);
        int gaps = report.Runs.Count(run => run.Result.Status != RunStatus.Success);
        int flagged = findings.Count(item => item.ValueStatus is "PotentiallySensitiveLabel" or
            "DeclaredPlaintextUnverified" or "AmbiguousDeclaration");
        page.Append("""
            <section class="panel executive-brief" aria-labelledby="executive-brief">
            <p class="section-kicker">Review checklist</p>
            <h2 id="executive-brief" tabindex="-1">Executive brief</h2>
            <p class="eyeline">Start with the evidence that needs confirmation. This inventory does not establish exposure, severity, or compliance.</p>
            <div class="brief-grid">
            """);
        Summary("Execution gaps", report.Runs.Count == 0 ? "No module results were recorded." :
            Number(gaps) + " of " + Number(report.Runs.Count) + " recorded module runs did not report success.",
            "Check scope, permissions, and skipped or partial runs.", "Review execution coverage", "execution-coverage");
        Summary("Configuration signals", findings.Length == 0 ? "No configuration signals were recorded in this report." :
            Number(findings.Length) + " configuration rule matches were recorded.",
            "These are rule matches, not a count of confirmed issues.", "Review findings and evidence", "findings-heading");
        Summary("Verify declarations", flagged == 0 ? "No flagged declarations were recorded." :
            Number(flagged) + " matches indicate possible sensitive settings, declared plaintext, or ambiguity.",
            "Verify the configuration at its approved source before taking action.", "Open configuration review", "findings-heading");
        page.Append("</div></section>");

        void Summary(string title, string counts, string action, string link, string target)
        {
            // Fixed labels and actions plus formatted counts, never report-sourced values.
            page.Append("<article class=\"brief-card\"><h3>").Append(title).Append("</h3><p><strong>")
                .Append(counts).Append("</strong></p><p>").Append(action).Append("</p><a href=\"#")
                .Append(target).Append("\">").Append(link).Append("</a></article>");
        }
    }
}
