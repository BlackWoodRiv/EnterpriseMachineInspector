using EMI.Domain;

namespace EMI.Application.Analysis;

/// <summary>Projects bounded, already-supplied backup declarations and history into standard report observations.</summary>
public static class BackupScheduleReportEvidence
{
    public static Collection Project(BackupEvidenceAvailability scheduleAvailability, BackupScheduleDeclaration? declaration,
        BackupEvidenceAvailability historyAvailability, IReadOnlyList<BackupRunObservation> history,
        EventUtcInterval requestedHistory, DateTimeOffset projectedAt)
    {
        var summary = BackupScheduleHistory.Summarize(scheduleAvailability, declaration, historyAvailability, history, requestedHistory);
        var recorded = summary.History;
        var at = projectedAt.ToUniversalTime();
        const string schedule = "backup.schedule", runs = "backup.history";
        const string declarationSource = "Supplied backup declaration", historySource = "Supplied backup-run observations";

        Observation Field(string entity, string field, object? value, string? unit = null) =>
            new(entity, field, value, entity == schedule ? declarationSource : historySource, at, unit,
                value is null ? "Unresolved" : "Present", entity == schedule ? "Configured" : "Inferred");

        bool hasCount = recorded.Coverage is BackupEvidenceCoverage.Present or BackupEvidenceCoverage.NoEvidence;
        bool? scheduleDeclared = summary.ScheduleCoverage switch
        {
            BackupEvidenceCoverage.Present => true,
            BackupEvidenceCoverage.NoEvidence => false,
            _ => null
        };
        bool observedSchedule = summary.ScheduleCoverage is BackupEvidenceCoverage.Present or BackupEvidenceCoverage.NoEvidence;
        var resultStatus = observedSchedule && hasCount && recorded.Conflicting == 0 ? RunStatus.Success : RunStatus.Partial;
        var observations = new List<Observation>
        {
            Field(schedule, "declarationCoverage", summary.ScheduleCoverage.ToString()),
            Field(schedule, "scheduleDeclared", scheduleDeclared),
            Field(runs, "historyCoverage", recorded.Coverage.ToString()),
            Field(runs, "requestedWindowStartInclusiveUtc", summary.RequestedHistory.StartUtc),
            Field(runs, "requestedWindowEndExclusiveUtc", summary.RequestedHistory.EndUtc),
            Field(runs, "providerObservedRuns", hasCount ? recorded.Provider : null, "count"),
            Field(runs, "importedObservedRuns", hasCount ? recorded.Imported : null, "count"),
            Field(runs, "observedSucceeded", hasCount ? recorded.Succeeded : null, "count"),
            Field(runs, "observedFailed", hasCount ? recorded.Failed : null, "count"),
            Field(runs, "observedCancelled", hasCount ? recorded.Cancelled : null, "count"),
            Field(runs, "observedUnknownOutcome", hasCount ? recorded.Unknown : null, "count"),
            Field(runs, "conflictingRunRecords", hasCount ? recorded.Conflicting : null, "count"),
            Field(runs, "latestNonConflictingObservationUtc", recorded.LatestUtc)
        };

        if (summary.Schedule is { } known)
        {
            observations.Add(Field(schedule, "anchorUtc", known.Anchor));
            observations.Add(Field(schedule, "recurrence", known.Frequency.ToString()));
            observations.Add(Field(schedule, "recurrenceInterval", known.Interval, "count"));
            if (known.Frequency == BackupScheduleFrequency.WeeklyUtc)
                observations.Add(Field(schedule, "utcWeekdays", known.Days.ToString()));
            observations.Add(Field(schedule, "declarationProvenance", known.Provenance.ToString()));
        }

        return new(resultStatus,
            "Configured backup recurrence and independently observed runs. The requested window is not a claim of exhaustive history.",
            observations.AsReadOnly());
    }
}
