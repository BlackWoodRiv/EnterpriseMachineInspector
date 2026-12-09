namespace EMI.Application.Analysis;

public enum BackupEvidenceAvailability { NotSampled, Unavailable, Available }
public enum BackupEvidenceCoverage { NotSampled, Unavailable, NoEvidence, Present, Invalid, LimitExceeded }
public enum BackupScheduleFrequency { OnceUtc, DailyUtc, WeeklyUtc }
public enum BackupScheduleProvenance { ProviderDeclaration, OperatorDeclaration }
public enum BackupRunProvenance { ProviderHistory, ImportedHistory }
public enum BackupRunOutcome { Succeeded, Failed, Cancelled, Unknown }

[Flags]
public enum BackupUtcWeekdays
{
    None = 0, Monday = 1, Tuesday = 2, Wednesday = 4, Thursday = 8, Friday = 16, Saturday = 32, Sunday = 64
}

public readonly record struct BackupScheduleDeclaration(
    DateTimeOffset Anchor, BackupScheduleFrequency Frequency, int Interval,
    BackupUtcWeekdays Days, BackupScheduleProvenance Provenance);

public readonly record struct BackupRunObservation(
    Guid RunKey, DateTimeOffset CompletedAt, BackupRunOutcome Outcome, BackupRunProvenance Provenance);

public readonly record struct BackupObservedHistory(
    BackupEvidenceCoverage Coverage, int Provider, int Imported, int Succeeded, int Failed,
    int Cancelled, int Unknown, int Conflicting, DateTimeOffset? LatestUtc);

public readonly record struct BackupScheduleHistoryResult(
    BackupEvidenceCoverage ScheduleCoverage, BackupScheduleDeclaration? Schedule,
    EventUtcInterval RequestedHistory, BackupObservedHistory History);

/// <summary>Summarizes supplied UTC declarations and observed history independently; does not schedule or run backups.</summary>
public static class BackupScheduleHistory
{
    public const int MaximumRecords = 1024;
    private const BackupUtcWeekdays AllDays = (BackupUtcWeekdays)127;

    public static BackupScheduleHistoryResult Summarize(
        BackupEvidenceAvailability scheduleAvailability, BackupScheduleDeclaration? declaration,
        BackupEvidenceAvailability historyAvailability, IReadOnlyList<BackupRunObservation> history,
        EventUtcInterval requestedHistory)
    {
        ArgumentNullException.ThrowIfNull(history);
        if (requestedHistory.StartUtc == default || requestedHistory.EndUtc <= requestedHistory.StartUtc ||
            requestedHistory.EndUtc - requestedHistory.StartUtc > TimeSpan.FromDays(90))
            throw new ArgumentOutOfRangeException(nameof(requestedHistory));

        var window = new EventUtcInterval(requestedHistory.StartUtc.ToUniversalTime(), requestedHistory.EndUtc.ToUniversalTime());
        var scheduleCoverage = InitialCoverage(scheduleAvailability, declaration is not null);
        BackupScheduleDeclaration? schedule = null;
        if (scheduleCoverage == BackupEvidenceCoverage.Present && declaration is { } known)
        {
            if (Valid(known))
                schedule = known with { Anchor = known.Anchor.ToUniversalTime() };
            else
                scheduleCoverage = BackupEvidenceCoverage.Invalid;
        }

        return new(scheduleCoverage, schedule, window, SummarizeHistory(historyAvailability, history, window));
    }

    private static bool Valid(BackupScheduleDeclaration schedule) =>
        schedule.Anchor != default && schedule.Interval is >= 1 and <= 365 && Enum.IsDefined(schedule.Provenance) &&
        (schedule.Days & ~AllDays) == 0 && (schedule.Frequency switch
        {
            BackupScheduleFrequency.OnceUtc => schedule.Interval == 1 && schedule.Days == BackupUtcWeekdays.None,
            BackupScheduleFrequency.DailyUtc => schedule.Days == BackupUtcWeekdays.None,
            BackupScheduleFrequency.WeeklyUtc => schedule.Days != BackupUtcWeekdays.None,
            _ => false
        });

    private static BackupEvidenceCoverage InitialCoverage(BackupEvidenceAvailability availability, bool hasEvidence) =>
        availability switch
        {
            BackupEvidenceAvailability.NotSampled when !hasEvidence => BackupEvidenceCoverage.NotSampled,
            BackupEvidenceAvailability.Unavailable when !hasEvidence => BackupEvidenceCoverage.Unavailable,
            BackupEvidenceAvailability.Available when hasEvidence => BackupEvidenceCoverage.Present,
            BackupEvidenceAvailability.Available => BackupEvidenceCoverage.NoEvidence,
            _ => BackupEvidenceCoverage.Invalid
        };

    private static BackupObservedHistory SummarizeHistory(
        BackupEvidenceAvailability availability, IReadOnlyList<BackupRunObservation> history, EventUtcInterval window)
    {
        static BackupObservedHistory Empty(BackupEvidenceCoverage coverage) => new(coverage, 0, 0, 0, 0, 0, 0, 0, null);
        var state = InitialCoverage(availability, history.Count > 0);
        if (state != BackupEvidenceCoverage.Present)
            return Empty(state);
        if (history.Count > MaximumRecords)
            return Empty(BackupEvidenceCoverage.LimitExceeded);

        var rows = new Dictionary<Guid, BackupRunObservation>();
        var conflicts = new HashSet<Guid>();
        foreach (var row in history)
        {
            if (row.RunKey == Guid.Empty || row.CompletedAt == default ||
                !Enum.IsDefined(row.Outcome) || !Enum.IsDefined(row.Provenance))
                return Empty(BackupEvidenceCoverage.Invalid);
            if (row.CompletedAt < window.StartUtc || row.CompletedAt >= window.EndUtc)
                continue;
            if (!rows.TryAdd(row.RunKey, row) && rows[row.RunKey] != row)
                conflicts.Add(row.RunKey);
        }
        if (rows.Count == 0)
            return Empty(BackupEvidenceCoverage.NoEvidence);

        int provider = 0, imported = 0, success = 0, failed = 0, cancelled = 0, unknown = 0;
        DateTimeOffset? latest = null;
        foreach (var row in rows.Values)
        {
            if (conflicts.Contains(row.RunKey))
                continue;
            if (row.Provenance == BackupRunProvenance.ProviderHistory) provider++;
            else imported++;
            switch (row.Outcome)
            {
                case BackupRunOutcome.Succeeded: success++; break;
                case BackupRunOutcome.Failed: failed++; break;
                case BackupRunOutcome.Cancelled: cancelled++; break;
                default: unknown++; break;
            }
            if (latest is null || row.CompletedAt > latest.Value)
                latest = row.CompletedAt;
        }

        return new(BackupEvidenceCoverage.Present, provider, imported, success, failed, cancelled, unknown, conflicts.Count,
            latest?.ToUniversalTime());
    }
}
