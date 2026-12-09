using EMI.Application.Analysis;

internal static class RecordedRestoreVerificationTests
{
    internal static void Run(Action<bool, string> check)
    {
        var asOf = DateTimeOffset.UnixEpoch.AddDays(10);
        var earlier = new RestoreVerificationRecord(asOf.AddDays(-2), RestoreVerificationOutcome.Passed, RestoreVerificationSource.ExerciseRegister);
        var latest = new RestoreVerificationRecord(asOf.AddDays(-1).ToOffset(TimeSpan.FromHours(3.5)),
            RestoreVerificationOutcome.Failed, RestoreVerificationSource.OperatorRecord);
        var future = latest with { CompletedAt = asOf.AddTicks(1), Outcome = RestoreVerificationOutcome.Passed };
        const BackupFilePresence present = BackupFilePresence.ObservedPresent;
        const RestoreEvidenceAvailability available = RestoreEvidenceAvailability.Available;
        RecordedRestoreVerificationResult Summary(params RestoreVerificationRecord[] rows) =>
            RecordedRestoreVerification.Summarize(present, available, rows, asOf);

        check(Summary() is { FilePresence: present, Coverage: RestoreVerificationCoverage.NoRecord, Outcome: null },
            "A present archive is not evidence that a restore was ever tested");
        check(RecordedRestoreVerification.Summarize(present, RestoreEvidenceAvailability.NotSampled, [], asOf) is
                { Coverage: RestoreVerificationCoverage.NotSampled, Outcome: null } &&
            RecordedRestoreVerification.Summarize(present, RestoreEvidenceAvailability.Unavailable, [], asOf) is
                { Coverage: RestoreVerificationCoverage.Unavailable, Outcome: null },
            "Unqueried and unavailable restore histories differ from an available empty history");
        var result = Summary(earlier, future, latest);
        check(result is { Coverage: RestoreVerificationCoverage.Recorded, Outcome: RestoreVerificationOutcome.Failed,
                Source: RestoreVerificationSource.OperatorRecord, HasFutureRecord: true } &&
            result.CompletedAtUtc is { } time && time == asOf.AddDays(-1) && time.Offset == TimeSpan.Zero &&
            result.Age == TimeSpan.FromDays(1), "Latest non-future result retains exact age and source, not an older success");
        check(Summary(latest, future, latest, earlier) == result,
            "Duplicates, offsets and input order cannot alter latest-record selection");
        check(Summary(future) is { Coverage: RestoreVerificationCoverage.FutureOnly, Age: null, Outcome: null },
            "Future-only evidence is not a recorded restore outcome");
        check(Summary(earlier, latest with { CompletedAt = asOf, Outcome = RestoreVerificationOutcome.Inconclusive }) is
            { Outcome: RestoreVerificationOutcome.Inconclusive, Age.Ticks: 0 },
            "An inconclusive result at the exact assessment time supersedes older outcomes");
        check(Summary(latest, latest with { Outcome = RestoreVerificationOutcome.Passed }) is
            { Coverage: RestoreVerificationCoverage.Ambiguous, Outcome: null, Source: RestoreVerificationSource.OperatorRecord },
            "Outcome conflicts leave independent source provenance visible");
        check(Summary(latest, latest with { Source = RestoreVerificationSource.ExerciseRegister }) is
            { Coverage: RestoreVerificationCoverage.Ambiguous, Outcome: RestoreVerificationOutcome.Failed, Source: null },
            "Source conflicts do not invent provenance or erase consistent outcomes");
        check(RecordedRestoreVerification.Summarize(BackupFilePresence.ObservedAbsent, available, [earlier], asOf) is
            { FilePresence: BackupFilePresence.ObservedAbsent, Outcome: RestoreVerificationOutcome.Passed },
            "An absent current file does not erase an independently recorded restore result");
        check(Summary(latest with { Source = (RestoreVerificationSource)99 }) is
                { Coverage: RestoreVerificationCoverage.Invalid, Outcome: null } &&
            RecordedRestoreVerification.Summarize(present, RestoreEvidenceAvailability.Unavailable, [latest], asOf) is
                { Coverage: RestoreVerificationCoverage.Invalid, Outcome: null } &&
            Summary(Enumerable.Repeat(latest, RecordedRestoreVerification.MaximumRecords + 1).ToArray()) is
                { Coverage: RestoreVerificationCoverage.LimitExceeded, Outcome: null },
            "Invalid, contradictory and oversized requests expose no partial restore outcome");
    }
}
