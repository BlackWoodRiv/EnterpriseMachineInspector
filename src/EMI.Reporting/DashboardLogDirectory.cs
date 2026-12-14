using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using EMI.Domain;

namespace EMI.Reporting;

public static partial class ReportWriter
{
    private static void AppendLogDirectoryGrid(StringBuilder page, IReadOnlyList<Observation> observations, int moduleOrdinal)
    {
        const string directory = "logs.approvedDirectory";
        const string comparison = "logs.approvedDirectoryConfiguration";
        const string sources = "logs.approvedSources";
        var fields = observations.Where(row => row.Classification == DataClassification.Restricted &&
            (row.Entity is directory or comparison ||
             row.Entity == sources && row.Source == "Scoped supplied log-source metadata"))
            .ToLookup(row => (row.Entity, row.Field));

        object? Value(string entity, string field)
        {
            var candidates = fields[(entity, field)].Take(2).ToArray();
            return candidates is [{ ValueStatus: "Present" } accepted] ? accepted.Value : null;
        }
        static string? Text(object? value) => value switch
        {
            string s => s,
            JsonElement { ValueKind: JsonValueKind.String } element => element.GetString(),
            _ => null
        };
        string Count(string entity, string field, int maximum)
        {
            int? value = Value(entity, field) switch
            {
                int n => n,
                JsonElement { ValueKind: JsonValueKind.Number } j when j.TryGetInt32(out int n) => n,
                _ => null
            };
            return value is int count && count >= 0 && count <= maximum
                ? count.ToString(CultureInfo.InvariantCulture) : "Not recorded";
        }
        if (fields.Contains((sources, "sourceCoverage")))
        {
            page.Append("<p class=\"eyeline\">Counts refer to approved source metadata, not log contents or proof the logger is running.</p>");
            OpenGrid(page, FormattableString.Invariant($"log-source-summary-{moduleOrdinal}"), "Approved exact log sources",
                ["Evidence", "Result"]);
            Row("Overall source coverage", Text(Value(sources, "sourceCoverage")) switch
            {
                "AllApprovedSourcesDeclared" => "All approved sources reported",
                "Partial" => "Partial",
                _ => "Not recorded"
            });
            foreach (var (label, field) in new (string, string)[]
                {
                    ("Approved sources", "approvedSourceCount"),
                    ("Sources attempted", "attemptedSourceCount"),
                    ("Configured sources reported", "configuredSourceCount"),
                    ("Framework sources reported", "frameworkSourceCount"),
                    ("Rolled sources reported", "rolledSourceCount"),
                    ("Metadata unavailable", "metadataUnavailableSourceCount"),
                    ("Access denied", "deniedSourceCount"),
                    ("Not observed", "unobservedSourceCount"),
                    ("Unsupported", "unsupportedSourceCount"),
                    ("Approval expired (total)", "expiredSourceCount"),
                    ("Approval expired before probe", "expiredBeforeProbeSourceCount"),
                    ("Approval expired during probe", "expiredDuringProbeSourceCount"),
                    ("Clock moved backwards: evidence withheld", "clockRejectedSourceCount"),
                    ("Rejected declarations", "rejectedDeclarationCount")
                })
                Row(label, Count(sources, field, 256));
            CloseGrid(page);
        }
        if (!fields.Contains((directory, "directoryCoverage")) &&
            !fields.Contains((comparison, "directoryConfigurationCoverage"))) return;
        string? sample = Text(Value(directory, "directoryCoverage"));
        string? match = Text(Value(comparison, "directoryConfigurationCoverage"));
        string sampleLabel = sample switch
        {
            "Complete" => "Complete within approved directory",
            "EntryLimitReached" => "Partial: directory entry limit reached",
            "Partial" => "Partial: some entries could not be accepted",
            _ => "Not recorded"
        };
        string comparisonLabel = match switch
        {
            "ComparedWithinObservedDirectory" => "Compared with observed entries",
            "ComparedWithinPartialDirectory" => "Compared with a partial sample",
            "ComparisonApprovalExpired" => "Not compared: approval expired",
            "InputTimedOut" => "Not compared: supplied input timed out",
            "InputUnavailable" => "Not compared: supplied input unavailable",
            "InputAccessDenied" => "Not compared: access to supplied input denied",
            "InvalidEvidence" => "Not compared: supplied input invalid",
            "ExternalDeclaration" => "Not compared: external declaration",
            "LimitExceeded" => "Not compared: input limit reached",
            "UnsupportedFormat" => "Not compared: unsupported format",
            "NoRecognizedFramework" => "Not compared: no supported logging framework section",
            _ => "Not recorded"
        };
        page.Append("<p class=\"eyeline\">Only approved direct directory entries are shown as counts. Literal matches refer to supplied configuration declarations, not running log sinks. Unobserved declarations do not establish that files are missing.</p>");
        OpenGrid(page, FormattableString.Invariant($"log-directory-summary-{moduleOrdinal}"), "Approved log directory evidence",
            ["Evidence", "Result"]);
        Row("Directory coverage", sampleLabel);
        if (sampleLabel != "Not recorded")
        {
            Row("Directory entries observed", Count(directory, "observedEntryCount", 256));
            bool declaredRolled = Text(Value(directory, "declaredDirectoryCategory")) == "Rolled";
            string baseCount = Count(directory, "baseLogNameInRolledDirectoryCount", 256);
            Row("Rollover filename candidates", declaredRolled && baseCount == "Not recorded"
                ? "Not separable in this snapshot" : Count(directory, "rolledCandidateCount", 256));
            if (declaredRolled) Row("Plain log names in the declared rollover directory", baseCount);
        }
        Row("Configuration comparison", comparisonLabel);
        if (sampleLabel != "Not recorded" && match is ("ComparedWithinObservedDirectory" or "ComparedWithinPartialDirectory"))
        {
            Row("Active file declarations matched", Count(comparison, "observedFileSinkLiteralMatchCount", 128));
            Row("Archive declarations matched", Count(comparison, "observedArchiveLiteralMatchCount", 128));
            Row("Active file declarations not observed", Count(comparison, "unobservedDirectFileSinkDeclarationCount", 128));
            Row("Archive declarations not observed", Count(comparison, "unobservedDirectArchiveDeclarationCount", 128));
            Row("Serilog regular file declarations", Count(comparison, "declaredSerilogFileSinkCount", 128));
            Row("Serilog regular file exact matches", Count(comparison, "observedSerilogFileSinkLiteralMatchCount", 128));
            Row("Serilog audit file declarations", Count(comparison, "declaredSerilogAuditFileSinkCount", 128));
            Row("Serilog audit file exact matches", Count(comparison, "observedSerilogAuditLiteralMatchCount", 128));
            Row("NLog file declarations", Count(comparison, "declaredNLogFileTargetCount", 128));
            Row("NLog async file declarations (subset)", Count(comparison, "declaredNLogAsyncFileTargetCount", 128));
            Row("NLog active file exact matches", Count(comparison, "observedNLogFileTargetLiteralMatchCount", 128));
            Row("log4net appender declarations", Count(comparison, "declaredLog4NetFileAppenderCount", 128));
            Row("log4net appender exact matches", Count(comparison, "observedLog4netAppenderLiteralMatchCount", 128));
            Row("Active file relative name hints", Count(comparison, "fileSinkRelativeNameHintCount", 128));
            Row("Archive relative name hints", Count(comparison, "archiveRelativeNameHintCount", 128));
        }
        CloseGrid(page);

        void Row(string label, string value) =>
            page.Append("<tr><th scope=\"row\">").Append(WebUtility.HtmlEncode(label)).Append("</th><td>")
                .Append(WebUtility.HtmlEncode(value)).Append("</td></tr>");
    }
}
