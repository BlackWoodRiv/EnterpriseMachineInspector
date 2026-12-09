using System.Globalization;
using EMI.Domain;

namespace EMI.Application.Analysis;

public enum TaskTriggerCategory { Calendar, Boot, Logon, Idle, Event, SessionState }
public enum TaskObservationCoverage { Complete, Partial, AccessDenied, Unavailable }
public enum RecordedTaskOutcome { Unknown, Succeeded, Failed, Interrupted }
public sealed record SuppliedTaskSchedule(Guid Scope, Guid Task, DateTimeOffset ObservedAt, bool? Enabled,
    TaskObservationCoverage TriggerCoverage, IReadOnlyList<TaskTriggerCategory> Triggers, DateTimeOffset? NextScheduledAt);
public sealed record SuppliedTaskExecution(Guid Scope, Guid Task, DateTimeOffset ObservedAt, TaskObservationCoverage HistoryCoverage,
    DateTimeOffset? LastRunAt, RecordedTaskOutcome Outcome);

/// <summary>Reports approved supplied schedule and execution observations, never querying or running tasks.</summary>
public static class ApprovedTaskExecutionEvidence
{
    private const int MaximumTriggers = 32;
    private const string CoverageText = "Approved supplied task metadata. A next scheduled time or declared trigger does not establish that a task will run. No task was opened or executed.";
    private const string Entity = "task.approvedExecution";

    public static Collection Project(Guid scope, Guid task, DateTimeOffset asOf,
        SuppliedTaskSchedule? schedule, SuppliedTaskExecution? execution)
    {
        if (scope == Guid.Empty || task == Guid.Empty || asOf == default)
            return new(RunStatus.Partial, CoverageText, [], "TaskEvidenceScopeNotApproved");
        var at = asOf.ToUniversalTime();
        const string scheduleSource = "Approved supplied task schedule";
        const string historySource = "Approved supplied recorded task execution";
        var rows = new List<Observation>();
        var scheduleAt = at;
        var historyAt = at;
        string scheduleState = "NotCollected";
        string historyState = "NotCollected";
        if (schedule is not null)
        {
            if (schedule.Scope != scope || schedule.Task != task)
                scheduleState = "ScopeMismatch";
            else if (ValidCapture(schedule.ObservedAt) && schedule.Triggers is not null && Enum.IsDefined(schedule.TriggerCoverage))
            {
                scheduleAt = schedule.ObservedAt.ToUniversalTime();
                scheduleState = schedule.Triggers.Count > MaximumTriggers ? "LimitExceeded" :
                    schedule.Triggers.Any(kind => !Enum.IsDefined(kind)) ||
                    (!Observed(schedule.TriggerCoverage) && schedule.Triggers.Count != 0) ? "InvalidEvidence" :
                    schedule.TriggerCoverage.ToString();
            }
            else scheduleState = "InvalidEvidence";
        }
        bool observedTriggers = scheduleState is "Complete" or "Partial";
        bool? enabled = schedule is not null && schedule.Scope == scope && schedule.Task == task &&
            ValidCapture(schedule.ObservedAt) ? schedule.Enabled : null;
        Add("configuredEnabled", enabled, scheduleSource, scheduleAt, "Configured");
        Add("triggerCoverage", scheduleState, scheduleSource, scheduleAt, "Configured");
        var triggerRows = observedTriggers ? schedule?.Triggers : null;
        Add("observedTriggerCount", triggerRows?.Count, scheduleSource, scheduleAt, "Configured");
        if (triggerRows is not null)
            for (int i = 0; i < triggerRows.Count; i++)
                Add("triggerCategory" + (i + 1).ToString(CultureInfo.InvariantCulture), triggerRows[i].ToString(),
                    scheduleSource, scheduleAt, "Configured");
        var next = observedTriggers ? schedule!.NextScheduledAt : null;
        bool invalidNext = next is DateTimeOffset nextTime && (nextTime == default || nextTime < scheduleAt);
        Add("nextScheduledUtc", invalidNext ? null : Date(next), scheduleSource, scheduleAt, "Configured",
            invalidNext ? "InvalidEvidence" : null);

        if (execution is not null)
        {
            if (execution.Scope != scope || execution.Task != task)
                historyState = "ScopeMismatch";
            else if (ValidCapture(execution.ObservedAt) && Enum.IsDefined(execution.HistoryCoverage))
            {
                historyAt = execution.ObservedAt.ToUniversalTime();
                historyState = !Observed(execution.HistoryCoverage) &&
                    (execution.LastRunAt.HasValue || execution.Outcome != RecordedTaskOutcome.Unknown)
                    ? "InvalidEvidence" : execution.HistoryCoverage.ToString();
            }
            else historyState = "InvalidEvidence";
        }
        bool observedHistory = historyState is "Complete" or "Partial";
        var last = observedHistory ? execution!.LastRunAt : null;
        bool invalidLast = last is DateTimeOffset lastTime && (lastTime == default || lastTime > historyAt);
        string? outcome = observedHistory && last.HasValue && !invalidLast &&
            Enum.IsDefined(execution!.Outcome) && execution.Outcome != RecordedTaskOutcome.Unknown
                ? execution.Outcome.ToString() : null;
        Add("historyCoverage", historyState, historySource, historyAt, "Observed");
        Add("lastRunUtc", invalidLast ? null : Date(last), historySource, historyAt, "Observed",
            invalidLast ? "InvalidEvidence" : null);
        Add("lastResult", outcome, historySource, historyAt, "Observed");
        bool complete = enabled.HasValue && scheduleState == "Complete" && historyState == "Complete" &&
            !invalidNext && !invalidLast && (execution!.Outcome == RecordedTaskOutcome.Unknown || outcome is not null);
        return new(complete ? RunStatus.Success : RunStatus.Partial, CoverageText, rows.AsReadOnly());

        bool ValidCapture(DateTimeOffset captured) => captured != default && captured <= asOf;
        static bool Observed(TaskObservationCoverage value) => value is TaskObservationCoverage.Complete or TaskObservationCoverage.Partial;
        static string? Date(DateTimeOffset? value) => value?.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
        void Add(string field, object? value, string source, DateTimeOffset when, string kind, string? state = null) =>
            rows.Add(new(Entity, field, value, source, when, ValueStatus: state ??
                (value is null ? "NotCollected" : "Present"), EvidenceType: kind, Classification: DataClassification.Restricted));
    }
}
