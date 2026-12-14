using EMI.Domain;

namespace EMI.Application.Analysis;

public readonly record struct ApprovedIisLogWindow(Guid Scope, Guid Snapshot, Guid Site, Guid Pool, Guid LogSource,
    DateTimeOffset Start, DateTimeOffset End);
public enum SuppliedIisTopologyAssociation { Declared, AccessDenied, Unavailable }
public readonly record struct SuppliedIisTopologyLink(Guid Scope, Guid Snapshot, Guid Site, Guid Pool, Guid LogSource,
    DateTimeOffset ObservedAt, SuppliedIisTopologyAssociation Association);
public readonly record struct SuppliedIisRuntimeSample(Guid Scope, Guid Snapshot, Guid Pool,
    DateTimeOffset ObservedAt, IisWorkerSample Worker);
public readonly record struct SuppliedIisLogWindow(ApprovedIisLogWindow Window, LogReadEvidence Coverage)
{
    // Acquisition time of the supplied aggregate, not a timestamp for an individual log entry.
    public DateTimeOffset? CapturedAt { get; init; }
}

/// <summary>Correlates supplied, normalized IIS declarations and observations within one approved window.</summary>
public static class ApprovedIisLogWindowReport
{
    private const string Entity = "iis.approvedCorrelation";
    private const string TopologySource = "Approved supplied IIS site, pool and log-source declaration";
    private const string RuntimeSource = "Independent approved supplied pool-worker observation";
    private const string LogSource = "Approved supplied aggregate log-window observation";
    private const string ScopeText = "Supplied IIS topology, runtime and aggregate log evidence only. A shared time window does not prove causation, health, or source discovery. No activation, log reads, or endpoint checks.";

    public static Collection Project(ApprovedIisLogWindow approved, DateTimeOffset asOf,
        SuppliedIisTopologyLink? topology, SuppliedIisRuntimeSample? runtime, SuppliedIisLogWindow? log,
        LogSourceApproval? sourceApproval = null, SuppliedLogSourceProvenance? sourceEvidence = null)
    {
        if (approved.Scope == Guid.Empty || approved.Snapshot == Guid.Empty ||
            approved.Site == Guid.Empty || approved.Pool == Guid.Empty || approved.LogSource == Guid.Empty ||
            approved.Start == default || asOf == default || approved.End <= approved.Start || approved.End > asOf ||
            approved.End - approved.Start > TimeSpan.FromDays(1))
            return new(RunStatus.Partial, ScopeText, [], "IisLogWindowScopeNotApproved");

        DateTimeOffset reportAt = asOf.ToUniversalTime();
        var rows = new List<Observation>();
        string topologyStatus = topology switch
        {
            null => "NotCollected",
            { } item when item.Scope != approved.Scope || item.Snapshot != approved.Snapshot ||
                item.Site != approved.Site || item.Pool != approved.Pool || item.LogSource != approved.LogSource => "ScopeMismatch",
            { } item when !InWindow(item.ObservedAt) => "OutsideWindow",
            { } item when !Enum.IsDefined(item.Association) => "InvalidEvidence",
            { } item => item.Association.ToString()
        };
        string runtimeStatus = runtime switch
        {
            null => "NotCollected",
            { } item when item.Scope != approved.Scope || item.Snapshot != approved.Snapshot || item.Pool != approved.Pool => "ScopeMismatch",
            { } item when !InWindow(item.ObservedAt) => "OutsideWindow",
            { } item when !Enum.IsDefined(item.Worker) => "InvalidEvidence",
            { } item => item.Worker.ToString()
        };

        string logStatus;
        string logCaptureCoverage = log is null ? "NotCollected" : "CaptureTimeNotSupplied";
        DateTimeOffset? logCapturedAt = null;
        int? boundedCompleteCount = null;
        int? boundedPartialCount = null;
        if (log is not { } logSample) logStatus = "NotCollected";
        else if (logSample.Window != approved)
        {
            var window = logSample.Window;
            logStatus = window.Scope != approved.Scope || window.Snapshot != approved.Snapshot ||
                window.Site != approved.Site || window.Pool != approved.Pool || window.LogSource != approved.LogSource
                ? "ScopeMismatch" : "WindowMismatch";
            logCaptureCoverage = "NotComparable";
        }
        else if (logSample.CapturedAt is { } captured &&
            (captured < approved.Start || captured > asOf ||
                (logSample.Coverage.Window == LogWindowEvidence.Complete && captured < approved.End)))
        {
            logStatus = "CaptureTimeInconsistent";
            logCaptureCoverage = "CaptureTimeInconsistent";
        }
        else if (logSample.Coverage.ObservedRecords > 100_000)
        {
            logStatus = "LimitExceeded";
            logCaptureCoverage = "NotComparable";
        }
        else
        {
            if (logSample.CapturedAt is { } acceptedAt)
            {
                logCapturedAt = acceptedAt.ToUniversalTime();
                logCaptureCoverage = "SuppliedCaptureTime";
            }
            var outcome = ApplicationLogAccessCoverage.Classify(logSample.Coverage);
            // A successful supported read is evidence about access, not about coverage of the approved window.
            logStatus = logSample.Coverage is { Access: LogAccessAttempt.Readable, Format: LogFormatEvidence.Supported,
                    Window: LogWindowEvidence.Unknown } && outcome is (LogReadOutcome.Readable or LogReadOutcome.Unobserved)
                ? "RetentionOrCoverageGap" : outcome.ToString();
            if (logStatus is "Readable" or "EmptyWindow")
                boundedCompleteCount = logSample.Coverage.ObservedRecords;
            else if (logStatus == "RetentionOrCoverageGap" && logSample.Coverage.ObservedRecords is > 0)
                boundedPartialCount = logSample.Coverage.ObservedRecords;
        }

        string? sourceStatus = sourceApproval is { } grant
            ? ApprovedLogSourceProvenance.Classify(approved.Scope, approved.Snapshot, approved.LogSource,
                grant, sourceEvidence, asOf)
            : sourceEvidence.HasValue ? "ScopeNotApproved" : null;
        string sourceWindow = (sourceStatus, sourceEvidence) switch
        {
            ("Declared", { } evidence) => InWindow(evidence.Declaration.CapturedAt) ? "InsideWindow" : "OutsideWindow",
            (null, _) => "IndependentProvenanceNotSupplied",
            _ => "IndependentProvenanceNotComparable"
        };
        bool paired = topologyStatus == "Declared" &&
            (runtimeStatus is "RunningObserved" or "NoWorkerObserved") && boundedCompleteCount.HasValue &&
            (sourceStatus is null || sourceWindow == "InsideWindow");
        if (sourceStatus is not null)
        {
            Add("logSourceProvenanceCoverage", sourceStatus, "Independent approved log-source manifest",
                reportAt, "Inferred");
            if (sourceStatus == "Declared" && sourceApproval is { } declaredGrant)
                Add("approvedLogSourceCategory", declaredGrant.Kind.ToString(),
                    "Independent approved log-source manifest", reportAt, "Configured");
        }
        Add("logSourceWindowCoverage", sourceWindow, "Independent provenance capture compared with approved IIS window",
            reportAt, "Inferred");
        Add("approvedWindowStartUtc", approved.Start.ToUniversalTime(), "Approved supplied scope", reportAt, "Configured");
        Add("approvedWindowEndUtc", approved.End.ToUniversalTime(), "Approved supplied scope", reportAt, "Configured");
        Add("topologyAssociationCoverage", topologyStatus, TopologySource,
            topologyStatus is "Declared" or "AccessDenied" or "Unavailable" ? topology!.Value.ObservedAt.ToUniversalTime() : reportAt,
            "Configured");
        Add("workerObservationCoverage", runtimeStatus, RuntimeSource,
            runtimeStatus is "RunningObserved" or "NoWorkerObserved" or "NotSampled" or "Unavailable"
                ? runtime!.Value.ObservedAt.ToUniversalTime() : reportAt, "Observed");
        Add("logWindowCoverage", logStatus, LogSource, logCapturedAt ?? reportAt, "Observed");
        Add("logAggregateCaptureCoverage", logCaptureCoverage, LogSource, reportAt, "Inferred");
        if (logCapturedAt is { } captureAt)
            Add("logAggregateCapturedAtUtc", captureAt, LogSource, captureAt, "Observed");
        if (boundedCompleteCount is { } count)
            Add("observedWindowRecordCount", count, LogSource, logCapturedAt ?? reportAt, "Observed", unit: "count");
        if (boundedPartialCount is { } partialCount)
            Add("observedPartialRecordCount", partialCount,
                "Approved aggregate sample only; not a complete window total", logCapturedAt ?? reportAt, "Observed",
                unit: "count", valueStatus: "Partial");
        Add("temporalCorrelation", paired ? "ComparableEvidenceInApprovedWindow" : "MissingComparableEvidence",
            "Approved supplied evidence comparison", reportAt, "Inferred");
        string correlationBasis = !paired ? "NotComparable" : sourceWindow == "InsideWindow"
            ? "IndependentSourceCorroborated" : "SuppliedEvidenceOnly";
        Add("temporalCorrelationBasis", correlationBasis, "Approved supplied evidence comparison",
            reportAt, "Inferred");

        return new(paired ? RunStatus.Success : RunStatus.Partial, ScopeText, rows.AsReadOnly());

        bool InWindow(DateTimeOffset captured) => captured >= approved.Start && captured < approved.End;
        void Add(string field, object value, string source, DateTimeOffset at, string evidence,
            string? unit = null, string valueStatus = "Present") =>
            rows.Add(new(Entity, field, value, source, at, Unit: unit, ValueStatus: valueStatus,
                EvidenceType: evidence, Classification: DataClassification.Restricted));
    }
}
