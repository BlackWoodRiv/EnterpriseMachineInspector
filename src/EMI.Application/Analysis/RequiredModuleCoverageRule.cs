using EMI.Domain;

namespace EMI.Application.Analysis;

public enum CoverageRuleOutcome { Unknown, Pass, Fail }

public enum ModuleCoverageReason
{
    Missing, DuplicateEvidence, Success, Partial, Skipped, NotSupported, AccessDenied, Failed, Cancelled
}

public sealed record ModuleCoverageEvidence(string ModuleId, RunStatus Status);

public sealed record RequiredModuleCoverage(
    string ModuleId, CoverageRuleOutcome Outcome, ModuleCoverageReason Reason);

public sealed record RequiredModuleCoverageResult(
    CoverageRuleOutcome Outcome, IReadOnlyList<RequiredModuleCoverage> Modules);

/// <summary>Evaluates completeness for explicitly required collectors, not host compliance.</summary>
public static class RequiredModuleCoverageRule
{
    private static readonly HashSet<string> CatalogIds = new(Catalog.All.Select(m => m.Id), StringComparer.Ordinal);

    /// <summary>
    /// A reported failure or deliberate skip fails the coverage requirement. Missing, ambiguous,
    /// partial, inaccessible, unsupported, or cancelled runs leave it unknown. Only one successful
    /// record per required collector can pass. Evidence for other catalog collectors is not emitted.
    /// </summary>
    public static RequiredModuleCoverageResult Evaluate(
        IEnumerable<string> requiredModuleIds, IEnumerable<ModuleCoverageEvidence> evidence)
    {
        ArgumentNullException.ThrowIfNull(requiredModuleIds);
        ArgumentNullException.ThrowIfNull(evidence);

        var required = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var id in requiredModuleIds)
        {
            if (id is null || !CatalogIds.Contains(id) || !required.Add(id))
                throw new ArgumentException("Required module IDs must be unique catalog IDs.", nameof(requiredModuleIds));
        }

        if (required.Count == 0)
            throw new ArgumentException("At least one required module is needed.", nameof(requiredModuleIds));

        var observed = new Dictionary<string, RunStatus>(StringComparer.Ordinal);
        var duplicate = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in evidence)
        {
            if (item is null || item.ModuleId is null || !CatalogIds.Contains(item.ModuleId) ||
                !Enum.IsDefined(item.Status))
                throw new ArgumentException("Evidence must contain only known catalog IDs and run statuses.", nameof(evidence));

            if (required.Contains(item.ModuleId) && !observed.TryAdd(item.ModuleId, item.Status))
                duplicate.Add(item.ModuleId);
        }

        var modules = required.Select(id =>
            duplicate.Contains(id) ? Unknown(id, ModuleCoverageReason.DuplicateEvidence) :
            observed.TryGetValue(id, out var status) ? FromStatus(id, status) :
            Unknown(id, ModuleCoverageReason.Missing)).ToArray();

        var outcome = modules.Any(m => m.Outcome == CoverageRuleOutcome.Fail) ? CoverageRuleOutcome.Fail :
                      modules.All(m => m.Outcome == CoverageRuleOutcome.Pass) ? CoverageRuleOutcome.Pass :
                      CoverageRuleOutcome.Unknown;
        return new RequiredModuleCoverageResult(outcome, Array.AsReadOnly(modules));
    }

    private static RequiredModuleCoverage FromStatus(string id, RunStatus status) => status switch
    {
        RunStatus.Success => new(id, CoverageRuleOutcome.Pass, ModuleCoverageReason.Success),
        RunStatus.Partial => Unknown(id, ModuleCoverageReason.Partial),
        RunStatus.Skipped => new(id, CoverageRuleOutcome.Fail, ModuleCoverageReason.Skipped),
        RunStatus.NotSupported => Unknown(id, ModuleCoverageReason.NotSupported),
        RunStatus.AccessDenied => Unknown(id, ModuleCoverageReason.AccessDenied),
        RunStatus.Failed => new(id, CoverageRuleOutcome.Fail, ModuleCoverageReason.Failed),
        RunStatus.Cancelled => Unknown(id, ModuleCoverageReason.Cancelled),
        _ => throw new ArgumentOutOfRangeException(nameof(status))
    };

    private static RequiredModuleCoverage Unknown(string id, ModuleCoverageReason reason) =>
        new(id, CoverageRuleOutcome.Unknown, reason);
}
