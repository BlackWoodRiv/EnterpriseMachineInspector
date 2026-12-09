using System.Text.Json;
using EMI.Domain;

namespace EMI.Application.Analysis;

/// <summary>Produces restricted report observations containing only bounded diagnostic and consent-decision counts.</summary>
public static class DiagnosticExclusionReportEvidence
{
    public static Collection Project(IReadOnlyList<LogSegmentInput> input, LogSegmentBudget budget,
        IEnumerable<OperationConsentAudit>? suppliedAudit, DateTimeOffset projectedAt)
    {
        var segments = BoundedLogSegmentSummary.Analyze(input, budget);
        var audit = suppliedAudit is null ? null : OperationAuditSummary.TryCreate(suppliedAudit);
        const string logs = "diagnostic.segmentCounts", consent = "diagnostic.consentCounts";
        var at = projectedAt.ToUniversalTime();
        Observation Field(string scope, string field, object? value, string? unit = null) =>
            new(scope, field, value, scope == logs ? "Aggregate of supplied bounded diagnostic segments" :
                "Aggregate of supplied consent decisions", at, unit, value is null ? "Unresolved" : "Present", "Inferred",
                Classification: DataClassification.Restricted);

        var auditCoverage = suppliedAudit is null ? "NotSupplied" : audit is null ? "InvalidOrOverBudget" : "Observed";
        bool complete = segments.Limit == LogSegmentLimit.None && segments.MalformedLines == 0 &&
            segments.UnsupportedSegments == 0 && audit is not null;
        return new(complete ? RunStatus.Success : RunStatus.Partial,
            "Restricted aggregate diagnostics only. Recorded consent counts are evidence, not fresh authorization decisions.",
            Array.AsReadOnly(new[]
            {
                Field(logs, "completedSegments", segments.CompletedSegments, "count"),
                Field(logs, "unsupportedSegments", segments.UnsupportedSegments, "count"),
                Field(logs, "linesExamined", segments.LinesExamined, "count"),
                Field(logs, "validRecords", segments.ValidRecords, "count"),
                Field(logs, "malformedLines", segments.MalformedLines, "count"),
                Field(logs, "segmentLimit", segments.Limit.ToString()),
                Field(consent, "auditCoverage", auditCoverage),
                Field(consent, "consentDecisions", audit?.Total, "count"),
                Field(consent, "approvedDecisions", audit?.Approved, "count"),
                Field(consent, "requiresConsentDecisions", audit?.RequiresConsent, "count"),
                Field(consent, "rejectedOrInvalidDecisions", audit is null ? null : audit.Total - audit.Approved - audit.RequiresConsent, "count")
            }));
    }

    /// <summary>
    /// Writes a single bounded aggregate diagnostic line to a caller-controlled destination.
    /// No exception text, sources, record fields, identities or audit correlation IDs reach the line.
    /// </summary>
    public static void WriteDiagnosticLine(TextWriter destination, IReadOnlyList<LogSegmentInput> input,
        LogSegmentBudget budget, IEnumerable<OperationConsentAudit>? suppliedAudit)
    {
        ArgumentNullException.ThrowIfNull(destination);
        var logs = BoundedLogSegmentSummary.Analyze(input, budget);
        var audit = suppliedAudit is null ? null : OperationAuditSummary.TryCreate(suppliedAudit);
        string coverage = suppliedAudit is null ? "NotSupplied" : audit is null ? "InvalidOrOverBudget" : "Observed";
        destination.WriteLine(JsonSerializer.Serialize(new
        {
            kind = "diagnosticSummary",
            classification = DataClassification.Restricted,
            completedSegments = logs.CompletedSegments,
            unsupportedSegments = logs.UnsupportedSegments,
            linesExamined = logs.LinesExamined,
            validRecords = logs.ValidRecords,
            malformedLines = logs.MalformedLines,
            segmentLimit = logs.Limit.ToString(),
            auditCoverage = coverage,
            consentDecisions = audit?.Total,
            approvedDecisions = audit?.Approved,
            requiresConsentDecisions = audit?.RequiresConsent,
            rejectedOrInvalidDecisions = audit is null ? (int?)null : audit.Total - audit.Approved - audit.RequiresConsent
        }));
    }

}
