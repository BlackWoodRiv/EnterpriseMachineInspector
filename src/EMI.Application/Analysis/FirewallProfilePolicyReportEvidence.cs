using EMI.Domain;

namespace EMI.Application.Analysis;

/// <summary>Reports only the three scoped firewall profiles and their supplied, independently attributable policy fields.</summary>
public static class FirewallProfilePolicyReportEvidence
{
    public static Collection Project(IReadOnlyList<FirewallPolicySample> supplied, DateTimeOffset projectedAt)
    {
        ArgumentNullException.ThrowIfNull(supplied);
        if (supplied.Count > FirewallProfilePolicyEvidence.MaxSamples)
            throw new ArgumentOutOfRangeException(nameof(supplied));
        var samples = supplied.ToArray();
        var summary = FirewallProfilePolicyEvidence.Summarize(samples);
        var groups = samples.ToLookup(row => (row.Profile, row.Source));
        var at = projectedAt.ToUniversalTime();
        var output = new List<Observation>();

        foreach (var coverage in summary)
        {
            string entity = $"firewall.profile.{coverage.Profile}.{coverage.Source}";
            string source = coverage.Source switch
            {
                FirewallPolicySource.EffectiveProvider => "Supplied effective firewall provider",
                FirewallPolicySource.GroupPolicyDeclaration => "Supplied firewall Group Policy",
                _ => "Supplied firewall local policy"
            };
            var group = groups[(coverage.Profile, coverage.Source)];
            Add("policyProvenance", coverage.Source.ToString());
            Add("providerEvidenceFieldsObserved", coverage.ObservedFields, "count");
            Add("unavailableFieldCount", coverage.UnavailableFields, "count");
            Add("conflictingFieldCount", coverage.ConflictingFields, "count");
            AddField("enabled", group.Select(row => row.Enabled), value => value);
            AddField("defaultInbound", group.Select(row => row.DefaultInbound), value => value.ToString());
            AddField("defaultOutbound", group.Select(row => row.DefaultOutbound), value => value.ToString());

            void AddField<T>(string field, IEnumerable<T?> candidates, Func<T, object> format) where T : struct
            {
                var known = candidates.OfType<T>().Distinct().Take(2).ToArray();
                Add(field, known.Length == 1 ? format(known[0]) : null);
                Add(field + "Evidence", known.Length switch { 0 => "Unavailable", 1 => "Observed", _ => "Conflicting" });
            }

            void Add(string field, object? value, string? unit = null) =>
                output.Add(new(entity, field, value, source, at, unit, value is null ? "Unresolved" : "Present",
                    coverage.Source == FirewallPolicySource.EffectiveProvider ? "Observed" : "Configured",
                    Classification: DataClassification.Restricted));
        }

        bool effectiveComplete = summary.Where(row => row.Source == FirewallPolicySource.EffectiveProvider)
            .All(row => row.ObservedFields == 3 && row.ConflictingFields == 0);
        return new(effectiveComplete ? RunStatus.Success : RunStatus.Partial,
            "Selected firewall profiles only; declarations never substitute for effective policy. No rules, exposure checks or policy changes.",
            output.AsReadOnly());
    }
}
