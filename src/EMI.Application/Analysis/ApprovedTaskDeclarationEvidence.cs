using System.Globalization;
using EMI.Domain;

namespace EMI.Application.Analysis;

public enum TaskDeclaredPrincipalClass { LocalSystem, ServiceAccount, InteractiveAccount, Group, Other }
public enum TaskDeclaredLogonClass { Interactive, ServiceAccount, S4U, Other }
public enum TaskDeclaredActionClass { Executable, ComHandler, Other }
public enum TaskDeclaredOwnerClass { System, ServiceAccount, Operator, Group, Other }
public enum TaskDeclaredOverlapPolicy { Parallel, Queue, IgnoreNew, StopExisting }
public sealed record SuppliedTaskPrincipal(TaskObservationCoverage Coverage, TaskDeclaredPrincipalClass? Principal,
    TaskDeclaredLogonClass? Logon);
public sealed record SuppliedTaskActions(TaskObservationCoverage Coverage, IReadOnlyList<TaskDeclaredActionClass> Actions);
public sealed record SuppliedTaskSettings(TaskObservationCoverage Coverage, bool? AllowDemandStart, bool? RunOnlyIfIdle,
    TaskDeclaredOverlapPolicy? Overlap, uint? ExecutionTimeLimitSeconds);
public sealed record SuppliedTaskOwner(TaskObservationCoverage Coverage, TaskDeclaredOwnerClass? Owner);
public sealed record SuppliedTaskDeclarations(Guid Scope, Guid Task, DateTimeOffset ObservedAt,
    SuppliedTaskPrincipal? Principal, SuppliedTaskActions? Actions, SuppliedTaskSettings? Settings, SuppliedTaskOwner? Owner);

/// <summary>Reports approved normalized task declaration categories, not identities, executable details, or live effects.</summary>
public static class ApprovedTaskDeclarationEvidence
{
    private const int MaximumActions = 16;
    private const string CoverageText = "Approved supplied task declaration categories only. No account identifiers, command text, action payloads, or task execution are reported.";
    private const string Entity = "task.approvedDeclaration";

    public static Collection Project(Guid scope, Guid task, DateTimeOffset assessedAt, SuppliedTaskDeclarations? input)
    {
        if (scope == Guid.Empty || task == Guid.Empty || assessedAt == default ||
            (input is not null && (input.Scope != scope || input.Task != task || input.ObservedAt == default ||
             input.ObservedAt > assessedAt)))
            return new(RunStatus.Partial, CoverageText, [], "TaskDeclarationScopeNotApproved");
        if (input is null) return new(RunStatus.Partial, CoverageText, [], "TaskDeclarationNotCollected");

        var at = input.ObservedAt.ToUniversalTime();
        var rows = new List<Observation>();
        const string principalSource = "Approved supplied task principal categories";
        const string actionsSource = "Approved supplied ordered task action categories";
        const string settingsSource = "Approved supplied task settings";
        const string ownerSource = "Approved supplied task ownership category";
        var principal = input.Principal;
        var actions = input.Actions;
        var settings = input.Settings;
        var owner = input.Owner;

        string principalState = Coverage(principal?.Coverage, principal?.Principal is not null || principal?.Logon is not null,
            Valid(principal?.Principal) && Valid(principal?.Logon));
        Add("principalCoverage", principalState, principalSource);
        var principalClass = Observed(principalState) ? principal!.Principal?.ToString() : null;
        var logonClass = Observed(principalState) ? principal!.Logon?.ToString() : null;
        Add("principalCategory", principalClass, principalSource);
        Add("logonCategory", logonClass, principalSource);

        var declaredActions = actions?.Actions;
        string actionsState = declaredActions is { Count: > MaximumActions } ? "LimitExceeded" :
            Coverage(actions?.Coverage, declaredActions is { Count: > 0 },
                actions is null || (declaredActions is not null && declaredActions.All(value => Enum.IsDefined(value))));
        Add("actionCoverage", actionsState, actionsSource);
        var usableActions = Observed(actionsState) ? declaredActions : null;
        Add("observedActionCount", usableActions?.Count, actionsSource);
        if (usableActions is not null)
            for (int i = 0; i < usableActions.Count; i++)
                Add("actionCategory" + (i + 1).ToString(CultureInfo.InvariantCulture), usableActions[i].ToString(), actionsSource);

        string settingsState = Coverage(settings?.Coverage, settings?.AllowDemandStart is not null ||
            settings?.RunOnlyIfIdle is not null || settings?.Overlap is not null || settings?.ExecutionTimeLimitSeconds is not null,
            Valid(settings?.Overlap) && settings?.ExecutionTimeLimitSeconds is not > 31_536_000);
        Add("settingsCoverage", settingsState, settingsSource);
        var usableSettings = Observed(settingsState) ? settings : null;
        Add("allowDemandStart", usableSettings?.AllowDemandStart, settingsSource);
        Add("runOnlyIfIdle", usableSettings?.RunOnlyIfIdle, settingsSource);
        Add("declaredOverlapPolicy", usableSettings?.Overlap?.ToString(), settingsSource);
        Add("executionTimeLimit", usableSettings?.ExecutionTimeLimitSeconds, settingsSource, "seconds");

        string ownerState = Coverage(owner?.Coverage, owner?.Owner is not null, Valid(owner?.Owner));
        Add("ownerCoverage", ownerState, ownerSource);
        string? ownerClass = Observed(ownerState) ? owner!.Owner?.ToString() : null;
        Add("ownerCategory", ownerClass, ownerSource);
        bool complete = principalState == "Complete" && actionsState == "Complete" && settingsState == "Complete" &&
            ownerState == "Complete" && principalClass is not null && logonClass is not null && ownerClass is not null;
        return new(complete ? RunStatus.Success : RunStatus.Partial, CoverageText, rows.AsReadOnly());

        void Add(string field, object? value, string source, string? unit = null) =>
            rows.Add(new(Entity, field, value, source, at, unit, ValueStatus: value is null ? "NotCollected" : "Present",
                EvidenceType: "Configured", Classification: DataClassification.Restricted));
    }

    private static bool Valid<T>(T? value) where T : struct, Enum => !value.HasValue || Enum.IsDefined(value.Value);
    private static bool Observed(string state) => state is "Complete" or "Partial";
    private static string Coverage(TaskObservationCoverage? state, bool hasPayload, bool valid)
    {
        if (state is null) return "NotCollected";
        if (!valid || !Enum.IsDefined(state.Value) ||
            (state is TaskObservationCoverage.AccessDenied or TaskObservationCoverage.Unavailable && hasPayload))
            return "InvalidEvidence";
        return state.Value.ToString();
    }
}
