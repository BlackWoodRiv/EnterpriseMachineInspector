namespace EMI.Application.Analysis;

public enum LogAccessAttempt { NotAttempted, Readable, AccessDenied, Locked }
public enum LogFormatEvidence { Unknown, Supported, Unsupported }
public enum LogWindowEvidence { Unknown, Partial, Complete }

public enum LogReadOutcome
{
    Unobserved, Readable, AccessDenied, Locked, UnsupportedFormat,
    EmptyWindow, RetentionOrCoverageGap, InvalidEvidence
}

/// <summary>Normalized evidence for one supplied window; contains no path, timestamps or payload.</summary>
public readonly record struct LogReadEvidence(
    LogAccessAttempt Access,
    LogFormatEvidence Format = LogFormatEvidence.Unknown,
    LogWindowEvidence Window = LogWindowEvidence.Unknown,
    int? ObservedRecords = null);

public static class ApplicationLogAccessCoverage
{
    /// <summary>
    /// Classifies evidence without opening any log. EmptyWindow requires zero records and explicit
    /// complete coverage. A gap does not imply why evidence is missing or establish source retention.
    /// </summary>
    public static LogReadOutcome Classify(LogReadEvidence evidence)
    {
        if (!Enum.IsDefined(evidence.Access) || !Enum.IsDefined(evidence.Format) ||
            !Enum.IsDefined(evidence.Window) || evidence.ObservedRecords is < 0 ||
            (evidence.Window == LogWindowEvidence.Complete && evidence.ObservedRecords is null))
            return LogReadOutcome.InvalidEvidence;

        if (evidence.Access != LogAccessAttempt.Readable)
        {
            if (evidence.Format != LogFormatEvidence.Unknown ||
                evidence.Window != LogWindowEvidence.Unknown || evidence.ObservedRecords is not null)
                return LogReadOutcome.InvalidEvidence;

            return evidence.Access switch
            {
                LogAccessAttempt.AccessDenied => LogReadOutcome.AccessDenied,
                LogAccessAttempt.Locked => LogReadOutcome.Locked,
                _ => LogReadOutcome.Unobserved
            };
        }

        if (evidence.Format != LogFormatEvidence.Supported)
        {
            if (evidence.Window != LogWindowEvidence.Unknown || evidence.ObservedRecords is not null)
                return LogReadOutcome.InvalidEvidence;
            return evidence.Format == LogFormatEvidence.Unsupported
                ? LogReadOutcome.UnsupportedFormat : LogReadOutcome.Unobserved;
        }

        return evidence.Window switch
        {
            LogWindowEvidence.Partial => LogReadOutcome.RetentionOrCoverageGap,
            LogWindowEvidence.Complete => evidence.ObservedRecords == 0
                ? LogReadOutcome.EmptyWindow : LogReadOutcome.Readable,
            _ => evidence.ObservedRecords is > 0 ? LogReadOutcome.Readable : LogReadOutcome.Unobserved
        };
    }
}
