using EMI.Domain;

namespace EMI.Application.Analysis;

/// <summary>Projects already-scoped query coverage without writing a channel identifier or individual event data.</summary>
public static class EventWindowReportEvidence
{
    public static Collection Project(string opaqueScope, EventUtcInterval requested, WindowsEventReadResult read,
        DateTimeOffset projectedAt, DateTimeOffset? independentEarliestRetained = null)
    {
        ArgumentNullException.ThrowIfNull(read);
        bool hasCount = read.Outcome is WindowsEventReadOutcome.SourceExhausted or WindowsEventReadOutcome.RecordLimitReached;
        var outcome = read.Outcome;
        int? accepted = null;
        if (hasCount)
        {
            if (read.Records is not { Count: <= BoundedWindowsEventRead.MaxRecords } records ||
                (outcome == WindowsEventReadOutcome.RecordLimitReached && records.Count == 0) ||
                records.Any(record => !IsInWindow(record, requested)))
                outcome = WindowsEventReadOutcome.InvalidRecord;
            else
                accepted = records.Count;
        }

        var coverage = EventRetentionWindow.FromBoundedRead(opaqueScope, requested, read with { Outcome = outcome },
            independentEarliestRetained);
        return Format(coverage, accepted, outcome == WindowsEventReadOutcome.RecordLimitReached, projectedAt);
    }

    private static bool IsInWindow(WindowsEventRecordEvidence record, EventUtcInterval requested) =>
        record.Fields is { RecordId: > 0, EventId: >= 0 and <= ushort.MaxValue, Level: <= 5 } fields &&
        fields.Created != default && fields.Created >= requested.StartUtc && fields.Created < requested.EndUtc &&
        Enum.IsDefined(record.MessageStatus);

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
