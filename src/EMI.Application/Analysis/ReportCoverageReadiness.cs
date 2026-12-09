using EMI.Domain;

namespace EMI.Application.Analysis;

public enum ReportModuleReadinessState { Evaluated, NotSelected, ContradictoryReport, CancelledReport }

public sealed record ReportModuleReadiness(
    string ModuleId, CoverageRuleOutcome Outcome,
    ReportModuleReadinessState State, ModuleCoverageReason? Reason);

public sealed record ReportCoverageReadinessResult(
    CoverageRuleOutcome Outcome, IReadOnlyList<ReportModuleReadiness> Modules);

/// <summary>Adapts explicit scan-plan selection and normalized run statuses to coverage readiness.</summary>
public static class ReportCoverageReadiness
{
    private static readonly HashSet<string> CatalogIds = new(Catalog.All.Select(m => m.Id), StringComparer.Ordinal);

    /// <summary>
    /// Evaluates only explicitly selected evidence. A coherent partial report can cover a subset;
    /// contradictions or cancellation must not be used to establish readiness.
    /// </summary>
    public static ReportCoverageReadinessResult Evaluate(
        ScanReport report, IEnumerable<CollectorDescriptor> plan, IEnumerable<string> requiredModuleIds)
    {
        ArgumentNullException.ThrowIfNull(report);
        ArgumentNullException.ThrowIfNull(report.Runs);
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(requiredModuleIds);
        var selected = new HashSet<string>(StringComparer.Ordinal);
        foreach (var descriptor in plan)
        {
            if (descriptor is null || descriptor.Id is null || !CatalogIds.Contains(descriptor.Id) ||
                !selected.Add(descriptor.Id))
                throw new ArgumentException("Plan requires unique catalog module IDs.", nameof(plan));
        }

        if (!Enum.IsDefined(report.Status))
            throw new ArgumentException("Report status is not defined.", nameof(report));

        var evidence = new List<ModuleCoverageEvidence>();
        var seenModules = new HashSet<string>(StringComparer.Ordinal);
        var seenRunIds = new HashSet<Guid>();
        bool malformedScope = false, duplicate = false, nonSuccess = false, cancelledRun = false;
        foreach (var run in report.Runs)
        {
            if (run?.Collector?.Id is not string id || !CatalogIds.Contains(id) ||
                run.Result is null || !Enum.IsDefined(run.Result.Status))
                throw new ArgumentException("Report requires catalog module IDs and known run statuses.", nameof(report));

            if (!selected.Contains(id))
            {
                malformedScope = true;
                continue;
            }

            var status = run.Result.Status;
            evidence.Add(new ModuleCoverageEvidence(id, status));
            bool seenModule = !seenModules.Add(id);
            bool seenRunId = !seenRunIds.Add(run.RunId);
            duplicate |= seenModule || seenRunId;
            nonSuccess |= status != RunStatus.Success;
            cancelledRun |= status == RunStatus.Cancelled;
        }

        bool complete = seenModules.SetEquals(selected);
        bool contradictory = malformedScope || duplicate || (report.Status switch
        {
            RunStatus.Success => nonSuccess || !complete,
            RunStatus.Partial => cancelledRun || (!nonSuccess && complete),
            RunStatus.Cancelled => false,
            _ => true // The normalized scanner emits only Success, Partial, or Cancelled.
        });

        var coverage = RequiredModuleCoverageRule.Evaluate(requiredModuleIds, evidence);
        var readiness = coverage.Modules.Select(module =>
        {
            if (!selected.Contains(module.ModuleId))
                return new ReportModuleReadiness(module.ModuleId, CoverageRuleOutcome.Unknown,
                    ReportModuleReadinessState.NotSelected, null);
            if (contradictory)
                return new ReportModuleReadiness(module.ModuleId, CoverageRuleOutcome.Unknown,
                    ReportModuleReadinessState.ContradictoryReport, module.Reason);
            if (report.Status == RunStatus.Cancelled)
                return new ReportModuleReadiness(module.ModuleId, CoverageRuleOutcome.Unknown,
                    ReportModuleReadinessState.CancelledReport, module.Reason);
            return new ReportModuleReadiness(module.ModuleId, module.Outcome,
                ReportModuleReadinessState.Evaluated, module.Reason);
        }).ToArray();

        var outcome = readiness.Any(module => module.Outcome == CoverageRuleOutcome.Fail)
            ? CoverageRuleOutcome.Fail
            : readiness.All(module => module.Outcome == CoverageRuleOutcome.Pass)
                ? CoverageRuleOutcome.Pass : CoverageRuleOutcome.Unknown;
        return new ReportCoverageReadinessResult(outcome, Array.AsReadOnly(readiness));
    }
}
