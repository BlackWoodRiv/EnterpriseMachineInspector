using EMI.Application.Analysis;

(LogReadEvidence Evidence, LogReadOutcome Outcome, string Scenario)[] cases =
[
    (new(LogAccessAttempt.Readable, LogFormatEvidence.Supported, LogWindowEvidence.Complete, 3),
        LogReadOutcome.Readable, "Readable populated window"),
    (new(LogAccessAttempt.AccessDenied), LogReadOutcome.AccessDenied, "Read denied"),
    (new(LogAccessAttempt.Locked), LogReadOutcome.Locked, "Locked source"),
    (new(LogAccessAttempt.Readable, LogFormatEvidence.Unsupported),
        LogReadOutcome.UnsupportedFormat, "Readable bytes with an unsupported format"),
    (new(LogAccessAttempt.Readable, LogFormatEvidence.Supported, LogWindowEvidence.Complete, 0),
        LogReadOutcome.EmptyWindow, "Explicitly covered empty window"),
    (new(LogAccessAttempt.Readable, LogFormatEvidence.Supported, LogWindowEvidence.Partial, 0),
        LogReadOutcome.RetentionOrCoverageGap, "Unproven empty interval"),
    (new(LogAccessAttempt.Readable, LogFormatEvidence.Supported, LogWindowEvidence.Partial, 2),
        LogReadOutcome.RetentionOrCoverageGap, "Partial interval with some evidence"),
    (new(LogAccessAttempt.Readable, LogFormatEvidence.Supported, LogWindowEvidence.Unknown, 0),
        LogReadOutcome.Unobserved, "Zero records with unknown coverage"),
    (new(LogAccessAttempt.Readable, LogFormatEvidence.Supported, LogWindowEvidence.Unknown, 2),
        LogReadOutcome.Readable, "Readable data without complete coverage"),
    (new(LogAccessAttempt.Readable), LogReadOutcome.Unobserved, "Format not established"),
    (default, LogReadOutcome.Unobserved, "Read not attempted"),
    (new(LogAccessAttempt.AccessDenied, LogFormatEvidence.Supported, LogWindowEvidence.Complete, 0),
        LogReadOutcome.InvalidEvidence, "Denial cannot prove an empty interval"),
    (new(LogAccessAttempt.Readable, LogFormatEvidence.Unsupported, LogWindowEvidence.Unknown, 1),
        LogReadOutcome.InvalidEvidence, "Unsupported input cannot supply parsed counts"),
    (new(LogAccessAttempt.Readable, LogFormatEvidence.Supported, LogWindowEvidence.Complete),
        LogReadOutcome.InvalidEvidence, "Complete window requires a count"),
    (new(LogAccessAttempt.Readable, LogFormatEvidence.Supported, LogWindowEvidence.Complete, -1),
        LogReadOutcome.InvalidEvidence, "Negative counts are invalid"),
    (new((LogAccessAttempt)99), LogReadOutcome.InvalidEvidence, "Unknown access enumeration value")
];

foreach (var (evidence, expected, scenario) in cases)
{
    var outcome = ApplicationLogAccessCoverage.Classify(evidence);
    if (outcome != expected)
        throw new InvalidOperationException($"{scenario}: expected {expected}, got {outcome}.");
}
Console.WriteLine($"Application log access fixture: {cases.Length} checks passed.");
