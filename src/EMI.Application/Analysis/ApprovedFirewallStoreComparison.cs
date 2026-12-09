using System.Globalization;
using EMI.Domain;

namespace EMI.Application.Analysis;

public enum SuppliedFirewallStoreCoverage { Complete, Partial, AccessDenied, Unavailable }
public enum SuppliedFirewallStoreFilters { Complete, Partial, AccessDenied, Unavailable }

public readonly record struct SuppliedFirewallStore(Guid Scope, Guid Snapshot, FirewallPolicySource Source,
    DateTimeOffset ObservedAt, SuppliedFirewallStoreCoverage Coverage);
public readonly record struct SuppliedFirewallStoreRule(Guid Scope, Guid Snapshot, FirewallPolicySource Source,
    Guid RuleReference, SuppliedFirewallStoreFilters Filters);

/// <summary>Compares normalized references within one supplied snapshot. Never reads or changes a firewall.</summary>
public static class ApprovedFirewallStoreComparison
{
    private const int MaxRules = 64;
    private static readonly FirewallPolicySource[] Sources = Enum.GetValues<FirewallPolicySource>();
    private const string ScopeText = "Approved supplied firewall store coverage only. No enforcement, precedence, removal, or reachability inference.";

    public static Collection Project(Guid scope, Guid snapshot, DateTimeOffset asOf,
        IReadOnlyList<Guid> approvedRules, IReadOnlyList<SuppliedFirewallStore> stores,
        IReadOnlyList<SuppliedFirewallStoreRule> rules)
    {
        ArgumentNullException.ThrowIfNull(approvedRules);
        ArgumentNullException.ThrowIfNull(stores);
        ArgumentNullException.ThrowIfNull(rules);
        if (scope == Guid.Empty || snapshot == Guid.Empty || asOf == default ||
            approvedRules.Count is 0 or > MaxRules || stores.Count > 18 || rules.Count > 6 * MaxRules ||
            approvedRules.Contains(Guid.Empty) || approvedRules.Distinct().Count() != approvedRules.Count)
            return new(RunStatus.Partial, ScopeText, [], "FirewallStoreScopeOrLimit");

        DateTimeOffset reportAt = asOf.ToUniversalTime();
        var rows = new List<Observation>();
        var approved = approvedRules.ToHashSet();
        var localStores = stores.Where(s => s.Scope == scope && s.Snapshot == snapshot).ToLookup(s => s.Source);
        var localRules = rules.Where(r => r.Scope == scope && r.Snapshot == snapshot &&
            approved.Contains(r.RuleReference)).ToLookup(r => (r.Source, r.RuleReference));
        bool complete = localStores.All(s => Enum.IsDefined(s.Key)) &&
            localRules.All(r => Enum.IsDefined(r.Key.Source));
        if (!complete) Add("firewall.approvedStores", "sourceCoverage", "UnsupportedSource", null, reportAt);

        foreach (var source in Sources)
        {
            string entity = "firewall.approvedStore." + source;
            var supplied = localStores[source].Distinct().Take(2).ToArray();
            var store = supplied.Length == 1 ? supplied[0] : default;
            string state = supplied.Length switch
            {
                0 => "NotCollected",
                2 => "Ambiguous",
                _ when store.ObservedAt == default || store.ObservedAt > asOf ||
                    !Enum.IsDefined(store.Coverage) => "InvalidEvidence",
                _ => store.Coverage.ToString()
            };
            bool readable = state is "Complete" or "Partial";
            bool inconsistent = state is ("AccessDenied" or "Unavailable") &&
                approvedRules.Any(rule => localRules[(source, rule)].Any());
            if (inconsistent)
                state = "InvalidEvidence";
            DateTimeOffset at = supplied.Length == 1 && state != "InvalidEvidence"
                ? store.ObservedAt.ToUniversalTime() : reportAt;
            Add(entity, "storeCoverage", state, source, at);
            complete &= state == "Complete";

            for (int i = 0; i < approvedRules.Count; i++)
            {
                var variants = localRules[(source, approvedRules[i])].Distinct().Take(2).ToArray();
                string ruleState = !readable ? state : variants.Length switch
                {
                    0 when state == "Complete" => "AbsentFromCompleteComparableStore",
                    0 => "UnknownInPartialStore",
                    2 => "Ambiguous",
                    _ => "PresentInSuppliedStore"
                };
                string filters = ruleState == "PresentInSuppliedStore"
                    ? Enum.IsDefined(variants[0].Filters) ? variants[0].Filters.ToString() : "InvalidEvidence"
                    : ruleState == "AbsentFromCompleteComparableStore" ? "NotApplicable" : "NotCollected";
                string row = entity + ".rule:" + (i + 1).ToString(CultureInfo.InvariantCulture);
                Add(row, "ruleCoverage", ruleState, source, at);
                Add(row, "filterCoverage", filters, source, at);
                complete &= filters is "Complete" or "NotApplicable";
            }
        }

        return new(complete ? RunStatus.Success : RunStatus.Partial, ScopeText, rows.AsReadOnly());

        void Add(string group, string field, string value, FirewallPolicySource? source, DateTimeOffset at) =>
            rows.Add(new(group, field, value, source switch
            {
                FirewallPolicySource.LocalDeclaration => "Approved supplied local firewall store",
                FirewallPolicySource.GroupPolicyDeclaration => "Approved supplied firewall Group Policy store",
                FirewallPolicySource.EffectiveProvider => "Approved supplied effective firewall store provider",
                _ => "Approved supplied firewall comparison"
            }, at, ValueStatus: "Present",
                EvidenceType: source == FirewallPolicySource.EffectiveProvider ? "Observed" : "Configured",
                Classification: DataClassification.Restricted));
    }
}
