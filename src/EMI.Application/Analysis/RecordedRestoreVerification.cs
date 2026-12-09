namespace EMI.Application.Analysis;

public enum BackupFilePresence { Unknown, ObservedPresent, ObservedAbsent, Unavailable }
public enum RestoreEvidenceAvailability { NotSampled, Unavailable, Available }
public enum RestoreVerificationOutcome { Passed, Failed, Inconclusive }
public enum RestoreVerificationSource { OperatorRecord, BackupToolHistory, ExerciseRegister }
public enum RestoreVerificationCoverage { NotSampled, Unavailable, NoRecord, FutureOnly, Recorded, Ambiguous, Invalid, LimitExceeded }

public readonly record struct RestoreVerificationRecord(
    DateTimeOffset CompletedAt, RestoreVerificationOutcome Outcome, RestoreVerificationSource Source);

public readonly record struct RecordedRestoreVerificationResult(
    BackupFilePresence FilePresence, RestoreVerificationCoverage Coverage,
    RestoreVerificationOutcome? Outcome = null, RestoreVerificationSource? Source = null,
    DateTimeOffset? CompletedAtUtc = null, TimeSpan? Age = null, bool HasFutureRecord = false);

/// <summary>Describes already recorded restore tests. Never discovers backup files or starts a restore.</summary>
public static class RecordedRestoreVerification
{
    public const int MaximumRecords = 1024;

    /// <summary>
    /// The latest non-future record takes precedence, including an inconclusive outcome.
    /// Two claims at the same instant are ambiguous only where they differ.
    /// File presence is carried independently and never stands in for a test result.
    /// </summary>
    public static RecordedRestoreVerificationResult Summarize(
        BackupFilePresence filePresence, RestoreEvidenceAvailability availability,
        IReadOnlyList<RestoreVerificationRecord> records, DateTimeOffset asOf)
    {
        ArgumentNullException.ThrowIfNull(records);
        if (!Enum.IsDefined(filePresence))
            return new(BackupFilePresence.Unknown, RestoreVerificationCoverage.Invalid);
        if (!Enum.IsDefined(availability) || availability != RestoreEvidenceAvailability.Available && records.Count > 0)
            return new(filePresence, RestoreVerificationCoverage.Invalid);
        if (records.Count > MaximumRecords)
            return new(filePresence, RestoreVerificationCoverage.LimitExceeded);
        if (availability != RestoreEvidenceAvailability.Available)
            return new(filePresence, availability == RestoreEvidenceAvailability.NotSampled
                ? RestoreVerificationCoverage.NotSampled : RestoreVerificationCoverage.Unavailable);

        DateTimeOffset? latest = null;
        RestoreVerificationOutcome? outcome = null;
        RestoreVerificationSource? source = null;
        bool outcomeConflict = false, sourceConflict = false, future = false;
        foreach (var record in records)
        {
            if (record.CompletedAt == default || !Enum.IsDefined(record.Outcome) || !Enum.IsDefined(record.Source))
                return new(filePresence, RestoreVerificationCoverage.Invalid);
            if (record.CompletedAt > asOf)
            {
                future = true;
                continue;
            }

            if (latest is null || record.CompletedAt > latest.Value)
            {
                latest = record.CompletedAt;
                outcome = record.Outcome;
                source = record.Source;
                outcomeConflict = sourceConflict = false;
            }
            else if (record.CompletedAt == latest.Value)
            {
                if (outcome != record.Outcome) outcomeConflict = true;
                if (source != record.Source) sourceConflict = true;
            }
        }

        if (latest is null)
            return new(filePresence, future ? RestoreVerificationCoverage.FutureOnly : RestoreVerificationCoverage.NoRecord,
                HasFutureRecord: future);

        return new(filePresence, outcomeConflict || sourceConflict
                ? RestoreVerificationCoverage.Ambiguous : RestoreVerificationCoverage.Recorded,
            outcomeConflict ? null : outcome, sourceConflict ? null : source,
            latest.Value.ToUniversalTime(), asOf - latest.Value, future);
    }
}
