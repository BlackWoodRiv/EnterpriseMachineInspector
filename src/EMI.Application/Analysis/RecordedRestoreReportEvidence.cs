using EMI.Domain;

namespace EMI.Application.Analysis;

/// <summary>Projects already recorded restore tests independently of supplied file-presence evidence.</summary>
public static class RecordedRestoreReportEvidence
{
    public static Collection Project(BackupFilePresence filePresence, RestoreEvidenceAvailability availability,
        IReadOnlyList<RestoreVerificationRecord> records, DateTimeOffset asOf)
    {
        var summary = RecordedRestoreVerification.Summarize(filePresence, availability, records, asOf);
        var at = asOf.ToUniversalTime();
        const string archive = "backup.archive", history = "backup.restoreTest";
        Observation Field(string scope, string field, object? value, string? unit = null) =>
            new(scope, field, value, scope == archive ? "Supplied file-presence evidence" : "Supplied recorded restore-test evidence",
                at, unit, value is null ? "Unresolved" : "Present", "Inferred");

        bool? fileObserved = summary.FilePresence switch
        {
            BackupFilePresence.ObservedPresent => true,
            BackupFilePresence.ObservedAbsent => false,
            _ => null
        };
        bool historyObserved = summary.Coverage is RestoreVerificationCoverage.NoRecord or
            RestoreVerificationCoverage.Recorded or RestoreVerificationCoverage.Ambiguous or RestoreVerificationCoverage.FutureOnly;
        bool? future = historyObserved ? summary.HasFutureRecord : null;
        return new(RunStatus.Partial, "Historical restore-test evidence and supplied file presence are separate; no restore was run or validated now.",
            Array.AsReadOnly(new[]
            {
                Field(archive, "filePresenceEvidence", summary.FilePresence.ToString()),
                Field(archive, "fileObserved", fileObserved),
                Field(history, "restoreTestCoverage", summary.Coverage.ToString()),
                Field(history, "recordedRestoreOutcome", summary.Outcome?.ToString()),
                Field(history, "recordedRestoreProvenance", summary.Source?.ToString()),
                Field(history, "recordedRestoreCompletedAtUtc", summary.CompletedAtUtc),
                Field(history, "recordedRestoreAgeAtAssessment", summary.Age is { } age
                    ? (decimal)age.Ticks / TimeSpan.TicksPerSecond : null, "seconds"),
                Field(history, "futureRecordExcluded", future)
            }));
    }
}
