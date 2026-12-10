using System.Globalization;
using EMI.Domain;

namespace EMI.Application.Analysis;

public enum WindowsUpdateSourceKind { WindowsUpdate, ManagedIntranet, PolicyDefault }
public sealed record WindowsUpdatePolicyClaim(Guid Scope, DateTimeOffset ObservedAt, UpdateEvidenceCoverage Coverage,
    WindowsUpdateSourceKind? DeclaredSource);
public sealed record WindowsUpdateOutcomeClaim(Guid Event, DateTimeOffset ObservedAt, UpdateHistoryOperation Operation,
    UpdateHistoryOutcome Outcome);
public sealed record WindowsUpdateOutcomeWindow(Guid Scope, DateTimeOffset From, DateTimeOffset To,
    UpdateEvidenceCoverage Coverage, IReadOnlyList<WindowsUpdateOutcomeClaim> Events);

/// <summary>Reports supplied read-only update policy and recorded operation results, never performing updates.</summary>
public static class ApprovedWindowsUpdateSourceReport
{
    private const int MaximumEvents = 1024;
    private const string ScopeText = "Supplied update source policy and bounded recorded outcomes only. No update was run; these observations do not prove endpoint reachability or policy enforcement.";
    private const string PolicySource = "Approved supplied normalized Windows Update source policy";
    private const string OutcomeSource = "Approved supplied bounded Windows Update outcomes";

    public static Collection Project(Guid approvedScope, WindowsUpdatePolicyClaim? policy, WindowsUpdateOutcomeWindow? history,
        DateTimeOffset asOf) => Project(approvedScope, policy, history, asOf, null);

    internal static Collection Project(Guid approvedScope, WindowsUpdatePolicyClaim? policy, WindowsUpdateOutcomeWindow? history,
        DateTimeOffset asOf, DateTimeOffset? captureStartsAt)
    {
        if (approvedScope == Guid.Empty || asOf == default)
            return new(RunStatus.Partial, ScopeText, [], "UpdateSourceScopeNotApproved");
        var at = asOf.ToUniversalTime();
        var rows = new List<Observation>();
        const string policyEntity = "windowsUpdate.declaredSource";
        const string historyEntity = "windowsUpdate.observedOutcomes";

        string policyState = "NotCollected";
        WindowsUpdateSourceKind? source = null;
        var policyAt = at;
        if (policy is not null)
        {
            if (policy.Scope != approvedScope)
                policyState = "ScopeMismatch";
            else if (policy.ObservedAt == default || policy.ObservedAt > asOf || !Enum.IsDefined(policy.Coverage))
                policyState = "InvalidEvidence";
            else if (policy.ObservedAt < captureStartsAt)
                policyState = "OutsideCaptureWindow";
            else if (policy.DeclaredSource is { } declared && (!Enum.IsDefined(declared) ||
                policy.Coverage is UpdateEvidenceCoverage.AccessDenied or UpdateEvidenceCoverage.NotCollected))
                policyState = "InvalidEvidence";
            else
            {
                policyState = policy.Coverage.ToString();
                policyAt = policy.ObservedAt.ToUniversalTime();
                source = policy.DeclaredSource;
            }
        }
        Add(policyEntity, "sourcePolicyCoverage", policyState, PolicySource, policyAt, "Configured");
        Add(policyEntity, "declaredUpdateSource", source?.ToString(), PolicySource, policyAt, "Configured");

        var historyAt = at;
        string historyState = "NotCollected";
        var unique = new Dictionary<Guid, WindowsUpdateOutcomeClaim>();
        if (history is not null)
        {
            var events = history.Events;
            if (history.Scope != approvedScope)
                historyState = "ScopeMismatch";
            else if (history.From == default || history.To < history.From || history.To > asOf ||
                history.To - history.From > TimeSpan.FromDays(90) || events is null || !Enum.IsDefined(history.Coverage))
                historyState = "InvalidEvidence";
            // A captured history may describe events older than the capture approval.
            else if (history.To < captureStartsAt)
                historyState = "OutsideCaptureWindow";
            else if (events.Count > MaximumEvents)
                historyState = "LimitExceeded";
            else if (history.Coverage is UpdateEvidenceCoverage.AccessDenied or UpdateEvidenceCoverage.NotCollected &&
                events.Count != 0)
                historyState = "InvalidEvidence";
            else
            {
                historyState = history.Coverage.ToString();
                historyAt = history.To.ToUniversalTime();
                foreach (var row in events)
                {
                    if (row is null || row.Event == Guid.Empty || row.ObservedAt < history.From || row.ObservedAt > history.To ||
                        !Enum.IsDefined(row.Operation) || !Enum.IsDefined(row.Outcome) ||
                        (unique.TryGetValue(row.Event, out var previous) && previous != row))
                    {
                        historyState = "InvalidEvidence";
                        unique.Clear();
                        break;
                    }
                    unique.TryAdd(row.Event, row);
                }
            }
        }

        bool observed = historyState is "ObservedComplete" or "ObservedPartial";
        Add(historyEntity, "outcomeCoverage", historyState, OutcomeSource, historyAt, "Observed");
        Add(historyEntity, "observedEventCount", observed ? unique.Count : null, OutcomeSource, historyAt, "Observed");
        string? latestOutcome = null;
        DateTimeOffset? success = null, failure = null, latest = null;
        if (observed && unique.Count > 0)
        {
            latest = unique.Values.Max(row => row.ObservedAt);
            var latestKinds = unique.Values.Where(row => row.ObservedAt == latest).Select(row => row.Outcome).Distinct().ToArray();
            latestOutcome = latestKinds.Length == 1 ? latestKinds[0].ToString() : "Ambiguous";
            success = Latest(UpdateHistoryOutcome.Succeeded);
            failure = Latest(UpdateHistoryOutcome.Failed);
        }
        Add(historyEntity, "latestObservedOutcome", latestOutcome, OutcomeSource, historyAt, "Observed");
        Add(historyEntity, "latestObservedEventUtc", Date(latest), OutcomeSource, historyAt, "Observed");
        Add(historyEntity, "latestObservedSuccessUtc", Date(success), OutcomeSource, historyAt, "Observed");
        Add(historyEntity, "latestObservedFailureUtc", Date(failure), OutcomeSource, historyAt, "Observed");
        bool complete = source is not null && policyState == "ObservedComplete" &&
            historyState == "ObservedComplete" && latestOutcome is not ("Ambiguous" or "Unavailable");
        return new(complete ? RunStatus.Success : RunStatus.Partial, ScopeText, rows.AsReadOnly());

        DateTimeOffset? Latest(UpdateHistoryOutcome outcome) => unique.Values.Where(row => row.Outcome == outcome)
            .Select(row => (DateTimeOffset?)row.ObservedAt).Max();
        static string? Date(DateTimeOffset? value) => value?.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
        void Add(string entity, string field, object? value, string provenance, DateTimeOffset time, string type) =>
            rows.Add(new(entity, field, value, provenance, time, ValueStatus: value is null ? "NotCollected" : "Present",
                EvidenceType: type, Classification: DataClassification.Restricted));
    }
}
