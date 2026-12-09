using EMI.Domain;

namespace EMI.Application.Analysis;

/// <summary>Projects already-scoped query coverage without writing a channel identifier or individual event data.</summary>
public static class EventWindowReportEvidence
{
    public static Collection Project(string opaqueScope, EventUtcInterval requested, WindowsEventReadResult read,
        DateTimeOffset projectedAt, DateTimeOffset? independentEarliestRetained = null)
    {
        var coverage = EventRetentionWindow.FromBoundedRead(opaqueScope, requested, read, independentEarliestRetained);
        int? accepted = read.Outcome is WindowsEventReadOutcome.SourceExhausted or WindowsEventReadOutcome.RecordLimitReached
            ? read.Records.Count : null;
        return Format(coverage, accepted, read.Outcome == WindowsEventReadOutcome.RecordLimitReached, projectedAt);
    }

    public static Collection ProjectCancelled(string opaqueScope, EventUtcInterval requested, DateTimeOffset projectedAt) =>
        Format(EventRetentionWindow.Evaluate(opaqueScope, requested, EventWindowQueryState.Cancelled), null, false, projectedAt);

    private static Collection Format(EventRetentionWindowResult coverage, int? accepted, bool countIsLowerBound,
        DateTimeOffset projectedAt)
    {
        const string entity = "eventWindow";
        const string source = "Supplied bounded event-query evidence";
        var at = projectedAt.ToUniversalTime();
        Observation Field(string field, object? value, string? unit = null) =>
            new(entity, field, value, source, at, unit, value is null ? "Unresolved" : "Present", "Inferred");

        var status = coverage.QueryState switch
        {
            EventWindowQueryState.Complete => RunStatus.Success,
            EventWindowQueryState.AccessDenied => RunStatus.AccessDenied,
            EventWindowQueryState.Cancelled => RunStatus.Cancelled,
            _ => RunStatus.Partial
        };
        bool? lowerBound = accepted is null ? null : countIsLowerBound;
        return new(status, "Requested, evaluated and retained windows are independent. Query completion does not prove complete retention.",
            Array.AsReadOnly(new[]
            {
                Field("queryState", coverage.QueryState.ToString()),
                Field("requestedWindowStartInclusiveUtc", coverage.Requested.StartUtc),
                Field("requestedWindowEndExclusiveUtc", coverage.Requested.EndUtc),
                Field("evaluatedWindowStartInclusiveUtc", coverage.Actual?.StartUtc),
                Field("evaluatedWindowEndExclusiveUtc", coverage.Actual?.EndUtc),
                Field("retentionBoundary", coverage.RetentionBoundary.ToString()),
                Field("earliestIndependentlyRetainedUtc", coverage.EarliestRetainedUtc),
                Field("acceptedRecordCount", accepted, "count"),
                Field("acceptedCountIsLowerBound", lowerBound)
            }));
    }
}
