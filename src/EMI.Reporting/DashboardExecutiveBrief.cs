using System.Globalization;
using System.Text;
using EMI.Domain;

namespace EMI.Reporting;

public static partial class ReportWriter
{
    private static void AppendExecutiveBrief(StringBuilder page, ScanReport report, Observation[] findings)
    {
        static string Number(int value) => value.ToString(CultureInfo.InvariantCulture);
        int total = report.Runs.Count;
        int completed = report.Runs.Count(run => run.Result.Status == RunStatus.Success);
        int partial = report.Runs.Count(run => run.Result.Status == RunStatus.Partial);
        int unavailable = total - completed - partial;
        int denied = report.Runs.Count(run => run.Result.Status == RunStatus.AccessDenied);
        int unsupported = report.Runs.Count(run => run.Result.Status == RunStatus.NotSupported);
        int flagged = findings.Count(item => item.ValueStatus is "PotentiallySensitiveLabel" or
            "DeclaredPlaintextUnverified" or "AmbiguousDeclaration");
        page.Append("""
            <section class="panel executive-brief" aria-labelledby="executive-brief">
            <p class="section-kicker">Scan results in brief</p>
            <h2 id="executive-brief" tabindex="-1">
            """).Append(ReportIcon("brief")).Append("""
            Executive brief</h2>
            <p class="eyeline">Read coverage first, then review the evidence and decide what needs a follow-up.</p>
            <div class="brief-grid">
            """);
        Summary("coverage", "01", "What did the scan cover?", total == 0 ? "No module results were recorded." :
            Number(completed) + " complete · " + Number(partial) + " partial · " + Number(unavailable) + " without a successful or partial result",
            total == 0 ? "Check which modules were selected." :
            "Of those without usable results: " + Number(denied) + " denied, " + Number(unsupported) +
                " unsupported, " + Number(unavailable - denied - unsupported) + " failed, skipped or cancelled. Unavailability does not mean absence.",
            "See coverage by status", "execution-coverage");
        Summary("search", "02", "What did the scan find?",
            findings.Length == 0 ? "No configuration rule matches were recorded." :
            Number(findings.Length) + " configuration rule matches were recorded.",
            "A match is a clue, not a confirmed issue. No recorded matches does not mean the system is safe.",
            "See findings and their evidence", "findings-heading");
        Summary("checklist", "03", "What should I review next?",
            flagged == 0 ? "No matches in the declaration review group." :
            Number(flagged) + " of those matches need manual confirmation.",
            "Check sensitive-looking labels, possible plaintext declarations or ambiguous settings at their approved source.",
            "Open the configuration review", "findings-heading");
        page.Append("</div></section>");

        void Summary(string icon, string step, string title, string counts, string action, string link, string target)
        {
            // Fixed labels and actions plus formatted counts, never report-sourced values.
            page.Append("<article class=\"brief-card\"><p class=\"brief-step\">").Append(ReportIcon(icon))
                .Append("<span>Step ").Append(step).Append("</span></p><h3>").Append(title).Append("</h3><p><strong>")
                .Append(counts).Append("</strong></p><p>").Append(action).Append("</p><a href=\"#")
                .Append(target).Append("\">").Append(link).Append("</a></article>");
        }
    }
}
