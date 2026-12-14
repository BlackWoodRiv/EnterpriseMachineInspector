using System.Globalization;
using System.Text;
using System.Text.Json;
using EMI.Domain;

namespace EMI.Reporting;

public static partial class ReportWriter
{
    private static void AppendIisCorrelationGrid(StringBuilder page, IReadOnlyList<Observation> rows, int moduleOrdinal)
    {
        const string comparison = "Approved supplied evidence comparison";
        const string aggregate = "Approved supplied aggregate log-window observation";
        const string completeField = "observedWindowRecordCount";
        const string partialField = "observedPartialRecordCount";
        var fields = rows.Where(row => row.Entity == "iis.approvedCorrelation").ToLookup(row => row.Field);
        if (!fields["temporalCorrelationBasis"].Any(row => row.Source == comparison)) return;

        Observation? Find(string field, string source, string status = "Present")
        {
            var candidates = fields[field].Take(2).ToArray();
            return candidates is [var row] && row.Source == source && row.ValueStatus == status ? row : null;
        }

        string? Value(string field, string source) => Find(field, source)?.Value switch
        {
            string value => value,
            JsonElement { ValueKind: JsonValueKind.String } j => j.GetString(),
            _ => null
        };

        string Count(string field, string source, string status = "Present")
        {
            int? value = Find(field, source, status)?.Value switch
            {
                int n => n,
                JsonElement { ValueKind: JsonValueKind.Number } j when j.TryGetInt32(out int n) => n,
                _ => null
            };
            return value is >= 0 and <= 100_000 ? value.Value.ToString(CultureInfo.InvariantCulture) : "Not recorded";
        }

        string? coverage = Value("logWindowCoverage", aggregate);
        string? provenance = Value("logSourceWindowCoverage", "Independent provenance capture compared with approved IIS window");
        OpenGrid(page, FormattableString.Invariant($"iis-correlation-{moduleOrdinal}"), "Approved IIS log and worker evidence",
            ["Evidence", "Result"]);
        Row("Site, pool and log association", Value("topologyAssociationCoverage",
            "Approved supplied IIS site, pool and log-source declaration") switch
        {
            "Declared" => "Reported association",
            "AccessDenied" => "Access denied",
            "Unavailable" => "Unavailable",
            "ScopeMismatch" => "Different approved scope",
            "OutsideWindow" => "Outside the approved window",
            _ => "Not recorded"
        });
        Row("Worker sample", Value("workerObservationCoverage", "Independent approved supplied pool-worker observation") switch
        {
            "RunningObserved" => "Running worker observed",
            "NoWorkerObserved" => "No worker observed in the sample",
            "NotSampled" => "Not sampled",
            "Unavailable" => "Unavailable",
            "ScopeMismatch" => "Different approved scope",
            "OutsideWindow" => "Outside the approved window",
            _ => "Not recorded"
        });
        Row("Log window", coverage switch
        {
            "Readable" => "Complete window",
            "EmptyWindow" => "Complete window: no records",
            "RetentionOrCoverageGap" => "Incomplete or unknown coverage",
            "AccessDenied" => "Access denied",
            "Locked" => "Source locked",
            "UnsupportedFormat" => "Unsupported format",
            "CaptureTimeInconsistent" => "Capture time inconsistent with the approved window",
            "ScopeMismatch" => "Different approved scope",
            "WindowMismatch" => "Different approved window",
            "InvalidEvidence" => "Invalid evidence",
            "LimitExceeded" => "Sample limit exceeded",
            _ => "Not recorded"
        });
        Row("Complete-window records", coverage is ("Readable" or "EmptyWindow") && !fields.Contains(partialField)
            ? Count(completeField, aggregate) : "Not recorded");
        Row("Partial-sample records (not a window total)", coverage == "RetentionOrCoverageGap" && !fields.Contains(completeField)
            ? Count(partialField, "Approved aggregate sample only; not a complete window total", "Partial") : "Not recorded");
        Row("Independent source capture", provenance switch
        {
            "InsideWindow" => "Inside the approved window",
            "OutsideWindow" => "Outside the approved window",
            "IndependentProvenanceNotSupplied" => "Not supplied",
            "IndependentProvenanceNotComparable" => "Not comparable",
            _ => "Not recorded"
        });
        Row("Correlation basis", Value("temporalCorrelationBasis", comparison) switch
        {
            "IndependentSourceCorroborated" when provenance == "InsideWindow" => "Independent source corroborated",
            "SuppliedEvidenceOnly" when provenance == "IndependentProvenanceNotSupplied" => "Supplied evidence only",
            "NotComparable" => "Missing comparable evidence",
            _ => "Not recorded"
        });
        CloseGrid(page);
        page.Append("<p class=\"eyeline\">Evidence in the same window does not establish cause, live site health, or log discovery.</p>");

        void Row(string label, string value) =>
            page.Append("<tr><th scope=\"row\">").Append(label).Append("</th><td>").Append(value).Append("</td></tr>");
    }
}
