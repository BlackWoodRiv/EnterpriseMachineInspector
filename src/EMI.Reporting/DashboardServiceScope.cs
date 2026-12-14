using System.Globalization;
using System.Net;
using System.Text;
using EMI.Domain;

namespace EMI.Reporting;

public static partial class ReportWriter
{
    private static void AppendServiceScopeGrid(StringBuilder page, IReadOnlyList<Observation> observations, int moduleOrdinal)
    {
        const string prefix = "services.approvedOrigin:";
        var slots = observations
            .Where(item => item.Classification == DataClassification.Restricted &&
                item.Entity.StartsWith(prefix, StringComparison.Ordinal))
            .GroupBy(item => item.Entity)
            .Select(g => (Index: int.TryParse(g.Key.AsSpan(prefix.Length), NumberStyles.None,
                CultureInfo.InvariantCulture, out int index) && index is >= 1 and <= 128 &&
                g.Key == prefix + index.ToString(CultureInfo.InvariantCulture) ? index : 0, Rows: g.ToArray()))
            .Where(slot => slot.Index != 0 && slot.Rows.Any(item =>
                item.Field is "standardEnumerationOutcome" or "elevatedEnumerationOutcome" or "declaredOriginAssessment"))
            .OrderBy(slot => slot.Index).ToArray();
        if (slots.Length == 0) return;

        page.Append("<p class=\"eyeline\">These are supplied observations for the same approved service selections, not live verification. Visibility does not establish a service’s origin or why access differs.</p>");
        OpenGrid(page, FormattableString.Invariant($"service-scope-summary-{moduleOrdinal}"), "Approved service visibility and origin",
            ["Selection", "Origin evidence", "Catalog sample", "Publisher sample", "Standard access sample", "Elevated access sample", "Access comparison"]);
        foreach (var (index, rows) in slots)
        {
            page.Append("<tr><th scope=\"row\">").Append(FormattableString.Invariant($"Selection {index}")).Append("</th>");
            Cell("declaredOriginAssessment");
            Cell("catalogCoverage");
            Cell("publisherCoverage");
            Cell("standardEnumerationOutcome");
            Cell("elevatedEnumerationOutcome");
            Cell("enumerationComparisonOutcome");
            page.Append("</tr>");

            void Cell(string field)
            {
                var values = rows.Where(item => item.Field == field).Take(2).ToArray();
                string label = values.Length > 1 ? "Conflicting evidence" :
                    values is [{ ValueStatus: "Present", Value: string value }] ? Display(value) : "Not reported";
                page.Append("<td>").Append(WebUtility.HtmlEncode(label)).Append("</td>");
            }
        }
        CloseGrid(page);
    }

    private static string Display(string category) => category switch
    {
        "BothReportWindowsOrigin" => "Both sources indicate Windows",
        "WindowsCatalogOnly" => "Windows catalog only",
        "WindowsPublisherDeclared" => "Windows publisher declared",
        "OtherPublisherDeclared" => "Other publisher declared",
        "ConflictingOrigin" => "Sources disagree",
        "Visible" => "Observed",
        "Missing" => "Not observed in sample",
        "AccessDenied" => "Access denied",
        "Unsupported" => "Unsupported",
        "NotCollected" => "Not collected",
        "NotSupplied" => "No sample supplied",
        "SlotNotSupplied" => "Selection omitted from supplied source",
        "OutsideCaptureWindow" => "Outside the capture window",
        "Present" => "Evidence supplied",
        "NotAccessible" => "Access denied",
        "NotSupported" => "Unsupported",
        "OutsideSourceBudget" => "Source sample limit exceeded",
        "InvalidSourceCardinality" => "Invalid source sample",
        "Ambiguous" => "Conflicting evidence",
        "BothVisible" => "Observed under both",
        "NeitherObserved" => "Observed under neither",
        "StandardVisibleOnly" => "Observed under standard access only",
        "ElevatedVisibleOnly" => "Observed under elevated access only",
        "Incomplete" => "Incomplete evidence",
        "OutsideComparisonWindow" => "Samples too far apart",
        _ => "Unresolved"
    };
}
