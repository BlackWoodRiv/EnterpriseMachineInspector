using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using EMI.Domain;

namespace EMI.Reporting;

public static partial class ReportWriter
{
    private static void AppendProcessTrafficGrid(StringBuilder page, IReadOnlyList<Observation> rows, int moduleOrdinal)
    {
        var fields = rows.Where(row => row.Entity == "process.approvedTraffic" &&
            row.Classification == DataClassification.Restricted &&
            row.Source == "Scoped supplied monotonic process traffic evidence").ToLookup(row => row.Field);
        var coverage = Find("trafficCoverage");
        if (coverage is not { ValueStatus: "Present" }) return;
        static string? Token(object? value) => value switch
        {
            string token => token,
            JsonElement { ValueKind: JsonValueKind.String } element => element.GetString(),
            _ => null
        };
        var state = Token(coverage.Value);
        bool complete = state == "Complete";
        bool usable = state is "Complete" or "Partial" or "Unknown";
        bool completeProtocols = complete &&
            Find("trafficProtocolCoverage") is { ValueStatus: "Present" } protocol &&
            Token(protocol.Value) == "Complete";
        page.Append("<p class=\"eyeline\">Supplied offline sample only. Observed bytes are not whole-window totals unless sample coverage is complete. Rates are averages, not live throughput.</p>");
        OpenGrid(page, FormattableString.Invariant($"process-traffic-summary-{moduleOrdinal}"), "Offline process traffic summary",
            ["Evidence", "Result"]);
        Row("Sample coverage", state switch
        {
            "Complete" => "Complete supplied sample",
            "Partial" => "Partial supplied sample",
            "Unknown" => "Unknown coverage: event loss was not reported",
            "NotSupplied" => "No sample supplied",
            "ScopeMismatch" => "Sample did not match the approved scope",
            "OutsideCaptureWindow" => "Sample was outside the approved time window",
            "CaptureTimeMismatch" => "Sample timestamps and duration disagreed",
            "LimitExceeded" => "Sample exceeded a limit",
            "Invalid" => "Sample was invalid",
            _ => "Not recorded"
        });
        if (usable)
        {
            Row("Sample duration", Metric("sampleDuration", "seconds", false));
            Row("Dropped events", Metric("droppedEventCount", "count", false));
            Row("Matched events", Metric("matchedTrafficEventCount", "count", false));
            Row("Unattributed events", Metric("unattributedTrafficEventCount", "count", false));
            Row("Rejected events", Metric("rejectedTrafficEventCount", "count", false));
            Row("Unattributed bytes", Metric("observedUnattributedBytes", "bytes", true, complete));
            Row("Protocol subtotals", completeProtocols ? "Complete" : "Incomplete");
        }
        CloseGrid(page);
        if (!usable) return;

        OpenGrid(page, FormattableString.Invariant($"process-traffic-directions-{moduleOrdinal}"), "Selected process traffic by direction",
            ["Traffic", "Sent", "Received"]);
        Directions("Observed bytes", "observedSentBytes", "observedReceivedBytes", "bytes", complete);
        Directions("TCP bytes", "observedTcpSentBytes", "observedTcpReceivedBytes", "bytes", completeProtocols);
        Directions("UDP bytes", "observedUdpSentBytes", "observedUdpReceivedBytes", "bytes", completeProtocols);
        if (complete)
            Directions("Average rate", "averageSentBytesPerSecond", "averageReceivedBytesPerSecond", "bytes/second", true);
        else
        {
            string reason = state == "Unknown" ? "Not available without confirmed coverage" : "Not available for a partial sample";
            page.Append("<tr><th scope=\"row\">Average rate</th><td>").Append(WebUtility.HtmlEncode(reason))
                .Append("</td><td>").Append(WebUtility.HtmlEncode(reason)).Append("</td></tr>");
        }
        if (completeProtocols)
        {
            Directions("TCP average rate", "averageTcpSentBytesPerSecond", "averageTcpReceivedBytesPerSecond", "bytes/second", true);
            Directions("UDP average rate", "averageUdpSentBytesPerSecond", "averageUdpReceivedBytesPerSecond", "bytes/second", true);
        }
        else if (complete)
        {
            page.Append("<tr><th scope=\"row\">Protocol average rates</th><td colspan=\"2\">Not available without complete protocol classification</td></tr>");
        }
        CloseGrid(page);

        Observation? Find(string field) =>
            fields[field].Take(2).ToArray() is [var match] ? match : null;

        string Metric(string field, string unit, bool allowPartial, bool completeMeasure = true)
        {
            var row = Find(field);
            if (row is null || row.Unit != unit ||
                (row.ValueStatus != "Present" && (!allowPartial || row.ValueStatus != "Partial")))
                return "Not recorded";
            decimal? value = row.Value switch
            {
                int n => n,
                long n => n,
                decimal n => n,
                JsonElement { ValueKind: JsonValueKind.Number } j when j.TryGetDecimal(out decimal n) => n,
                _ => null
            };
            if (value is not decimal number || number < 0 ||
                (unit is "bytes" or "count" && decimal.Truncate(number) != number) ||
                (!completeMeasure && number == 0))
                return "Not recorded";
            string suffix = unit == "count" ? "" : " " + unit;
            return number.ToString(CultureInfo.InvariantCulture) + suffix +
                (!completeMeasure || row.ValueStatus == "Partial" ? " (partial observation)" : "");
        }

        void Row(string label, string value) =>
            page.Append("<tr><th scope=\"row\">").Append(WebUtility.HtmlEncode(label)).Append("</th><td>")
                .Append(WebUtility.HtmlEncode(value)).Append("</td></tr>");

        void Directions(string label, string sent, string received, string unit, bool completeMeasure) =>
            page.Append("<tr><th scope=\"row\">").Append(WebUtility.HtmlEncode(label)).Append("</th><td>")
                .Append(WebUtility.HtmlEncode(Metric(sent, unit, unit == "bytes", completeMeasure))).Append("</td><td>")
                .Append(WebUtility.HtmlEncode(Metric(received, unit, unit == "bytes", completeMeasure))).Append("</td></tr>");
    }
}
