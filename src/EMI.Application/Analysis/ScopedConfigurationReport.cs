using System.Globalization;
using EMI.Domain;

namespace EMI.Application.Analysis;

public sealed record ConfigurationSourceExportScope(int Priority, ConfigurationArtifactFormat Format);

/// <summary>One externally approved export scope, binding selected paths to opaque report references.</summary>
public sealed record ConfigurationExportApproval(DateTimeOffset ExpiresAt,
    IReadOnlyList<ConfigurationSettingSelection> Settings, IReadOnlyList<ConfigurationSourceExportScope> Sources);

/// <summary>Reports only authorized configuration presence and precedence; never renders raw names or values.</summary>
public static class ScopedConfigurationReport
{
    public static Collection Project(ConfigurationExportApproval? approval,
        IReadOnlyList<ConfigurationSettingSelection> selected, IReadOnlyList<int> priorities,
        IReadOnlyList<ConfigurationArtifact> artifacts, DateTimeOffset evidenceAt)
    {
        ArgumentNullException.ThrowIfNull(selected);
        ArgumentNullException.ThrowIfNull(priorities);
        ArgumentNullException.ThrowIfNull(artifacts);
        if (evidenceAt == default)
            throw new ArgumentOutOfRangeException(nameof(evidenceAt));

        const string guidance = "Approved presence evidence only; setting names and contents are not exported.";
        if (approval is null || approval.Settings is null || approval.Sources is null || approval.ExpiresAt <= evidenceAt ||
            selected.Count is 0 or > ScopedConfigurationParsing.MaximumSelections ||
            priorities.Count is 0 or > ScopedConfigurationParsing.MaximumSources ||
            artifacts.Count > ScopedConfigurationParsing.MaximumSources ||
            approval.Settings.Count != selected.Count || approval.Sources.Count != priorities.Count)
            return new(RunStatus.Skipped, guidance, [], "ConfigurationExportNotApproved");

        var approvedSettings = approval.Settings.ToHashSet();
        var approvedSources = approval.Sources.ToHashSet();
        var requestSettings = selected.ToArray();
        var requestPriorities = priorities.ToArray();
        var requestArtifacts = artifacts.ToArray();

        if (approvedSettings.Count != requestSettings.Length || approvedSources.Count != requestPriorities.Length ||
            approvedSources.Any(scope => scope is null || scope.Priority < 0 || !Enum.IsDefined(scope.Format)) ||
            !approvedSettings.SetEquals(requestSettings) ||
            !approvedSources.Select(scope => scope.Priority).ToHashSet().SetEquals(requestPriorities) ||
            requestArtifacts.Any(item => item is null || !approvedSources.Contains(new(item.Priority, item.Format))))
            return new(RunStatus.Skipped, guidance, [], "ConfigurationExportNotApproved");

        ScopedConfigurationEvidence result;
        try
        {
            result = ScopedConfigurationParsing.Inspect(requestPriorities, requestSettings, requestArtifacts);
        }
        catch (ArgumentException)
        {
            return new(RunStatus.Partial, guidance, [], "InvalidConfigurationExportEvidence");
        }

        const string source = "Scoped configuration parser (presence only)";
        var at = evidenceAt.ToUniversalTime();
        var rows = new List<Observation>(result.Sources.Count + result.Settings.Count * 2);
        foreach (var item in result.Sources)
            rows.Add(Field($"configuration.source.{item.Priority}", "sourceCoverage", item.Status.ToString()));
        foreach (var item in result.Settings.OrderBy(item => item.Reference))
        {
            string entity = $"configuration.setting.{item.Reference:N}";
            rows.Add(Field(entity, "presenceOutcome", item.Precedence.Resolution.Outcome.ToString()));
            rows.Add(Field(entity, "resolutionPriority", item.Precedence.Resolution.DecisivePriority));
            foreach (var scope in item.Precedence.Scopes.OrderByDescending(scope => scope.Priority))
            {
                string state = scope.HasContradiction ? "Conflicting" : scope.HasUnknown ? "Unobserved" :
                    scope.ObservedPresent ? "ObservedPresent" : "ObservedAbsent";
                rows.Add(Field(entity, "scopePresence." + scope.Priority.ToString(CultureInfo.InvariantCulture), state));
            }
        }

        bool complete = result.Sources.All(item => item.Status is ConfigurationArtifactStatus.Observed or
            ConfigurationArtifactStatus.Missing) &&
            result.Settings.All(item => item.Precedence.Resolution.Outcome is ConfigurationPresenceOutcome.Present or
                ConfigurationPresenceOutcome.Absent);
        return new(complete ? RunStatus.Success : RunStatus.Partial, guidance, rows.AsReadOnly());

        Observation Field(string entity, string field, object? value) =>
            new(entity, field, value, source, at, ValueStatus: value is null ? "Unresolved" : "Present",
                EvidenceType: "Inferred", Classification: DataClassification.Restricted);
    }
}
