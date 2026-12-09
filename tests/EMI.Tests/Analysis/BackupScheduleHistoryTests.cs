using System.Text.Json;
using EMI.Application.Analysis;

internal static class BackupScheduleHistoryTests
{
    internal static void Run(Action<bool, string> check)
    {
        const BackupEvidenceAvailability available = BackupEvidenceAvailability.Available;
        var start = DateTimeOffset.UnixEpoch.AddDays(1);
        var window = new EventUtcInterval(start, start.AddDays(7));
        var configured = new BackupScheduleDeclaration(start.ToOffset(TimeSpan.FromHours(3.5)), BackupScheduleFrequency.WeeklyUtc,
            2, BackupUtcWeekdays.Monday | BackupUtcWeekdays.Thursday, BackupScheduleProvenance.OperatorDeclaration);
        var first = new BackupRunObservation(Guid.NewGuid(), start, BackupRunOutcome.Failed, BackupRunProvenance.ProviderHistory);
        var second = new BackupRunObservation(Guid.NewGuid(), start.AddDays(1), BackupRunOutcome.Cancelled, BackupRunProvenance.ImportedHistory);
        var end = new BackupRunObservation(Guid.NewGuid(), window.EndUtc, BackupRunOutcome.Succeeded, BackupRunProvenance.ProviderHistory);

        BackupScheduleHistoryResult Evaluate(params BackupRunObservation[] rows) =>
            BackupScheduleHistory.Summarize(available, configured, available, rows, window);

        var result = Evaluate(first, second, end);
        check(result.RequestedHistory == window && result.Schedule is { } schedule && schedule.Anchor.Offset == TimeSpan.Zero &&
            schedule.Anchor == start && schedule.Frequency == BackupScheduleFrequency.WeeklyUtc &&
            schedule.Days == configured.Days && schedule.Interval == 2 && schedule.Provenance == BackupScheduleProvenance.OperatorDeclaration,
            "The explicitly UTC recurrence round-trips with exact interval, weekdays and declaration provenance");
        check(result.History is { Coverage: BackupEvidenceCoverage.Present, Provider: 1, Imported: 1, Failed: 1, Cancelled: 1, Succeeded: 0 } &&
            result.History.LatestUtc == second.CompletedAt, "History includes the exact start, excludes the exact end, and distinguishes recorded outcomes");
        check(Evaluate(end).History.Coverage == BackupEvidenceCoverage.NoEvidence && Evaluate().Schedule is not null,
            "An active declaration does not imply a run and a half-open interval cannot include boundary data");
        check(Evaluate(first, second, first with { CompletedAt = first.CompletedAt.ToOffset(TimeSpan.FromHours(-3)) }, end) == result,
            "Exact duplicates with different time offsets do not inflate history");
        var conflicted = Evaluate(first, first with { Outcome = BackupRunOutcome.Succeeded }, second);
        check(conflicted.History is { Conflicting: 1, Failed: 0, Succeeded: 0, Cancelled: 1 } && conflicted.Schedule == result.Schedule,
            "Conflicting run records are isolated without changing configuration or unrelated rows");
        check(BackupScheduleHistory.Summarize(BackupEvidenceAvailability.Unavailable, null, available, [first], window) is
                { ScheduleCoverage: BackupEvidenceCoverage.Unavailable, History.Failed: 1 } &&
            BackupScheduleHistory.Summarize(available, configured, BackupEvidenceAvailability.NotSampled, [], window) is
                { ScheduleCoverage: BackupEvidenceCoverage.Present, History.Coverage: BackupEvidenceCoverage.NotSampled },
            "Denied observations of one axis never change independently known coverage of the other");
        check(BackupScheduleHistory.Summarize(available, configured with { Days = (BackupUtcWeekdays)128 }, available, [first], window) is
                { ScheduleCoverage: BackupEvidenceCoverage.Invalid, Schedule: null, History.Failed: 1 } &&
            Evaluate(first with { Provenance = (BackupRunProvenance)99 }) is
                { ScheduleCoverage: BackupEvidenceCoverage.Present, History.Coverage: BackupEvidenceCoverage.Invalid },
            "Malformed schedule and history can fail independently without hiding trustworthy evidence");
        check(Evaluate(Enumerable.Repeat(first, BackupScheduleHistory.MaximumRecords + 1).ToArray()).History.Coverage ==
            BackupEvidenceCoverage.LimitExceeded, "Oversized run history does not silently truncate or count partial rows");
        check(!JsonSerializer.Serialize(result).Contains(first.RunKey.ToString(), StringComparison.Ordinal),
            "Opaque history row identities never appear in the report aggregate");
    }
}
