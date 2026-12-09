using System.Globalization;
using EMI.Domain;

namespace EMI.Application.Analysis;

public enum SuppliedFirewallDirection { Inbound, Outbound }
public enum SuppliedFirewallAction { Allow, Block }
public enum FirewallFilterFamily { Address, Port, Application, Service, Protocol }
public enum FirewallFilterState { Observed, AccessDenied, Unavailable }
public enum FirewallFilterCategory
{
    AnyDeclared, RestrictedAddress, RestrictedPort, ApplicationReference, ServiceReference,
    Tcp, Udp, Icmp, OtherProtocol
}
public readonly record struct SuppliedFirewallRule(Guid Scope, Guid Reference, DateTimeOffset ObservedAt,
    SuppliedFirewallDirection Direction, SuppliedFirewallAction Action);
public readonly record struct SuppliedFirewallFilter(Guid Scope, Guid RuleReference, DateTimeOffset ObservedAt,
    FirewallFilterFamily Family, FirewallFilterState State, FirewallFilterCategory? Category = null);

/// <summary>Joins already supplied firewall declarations within a fixed approved scope. No addresses, ports, identities or exposed endpoint inference.</summary>
public static class ApprovedFirewallFilterReport
{
    private const int MaximumRules = 64, MaximumFilters = 512;
    private static readonly FirewallFilterFamily[] Families = Enum.GetValues<FirewallFilterFamily>();
    private const string ScopeText = "Supplied approved firewall rule and filter categories only. No firewall operation, endpoint query, or reachability inference.";
    private const string RuleSource = "Approved supplied firewall rule declaration";
    private const string FilterSource = "Approved supplied normalized rule filter";

    public static Collection Project(Guid scope, IReadOnlyList<Guid> approvedRules, IReadOnlyList<SuppliedFirewallRule> rules,
        IReadOnlyList<SuppliedFirewallFilter> filters, DateTimeOffset asOf)
    {
        ArgumentNullException.ThrowIfNull(approvedRules);
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentNullException.ThrowIfNull(filters);
        if (scope == Guid.Empty || asOf == default || approvedRules.Count is 0 or > MaximumRules ||
            rules.Count > MaximumRules * 2 || filters.Count > MaximumFilters ||
            approvedRules.Contains(Guid.Empty) || approvedRules.Distinct().Count() != approvedRules.Count)
            return new(RunStatus.Partial, ScopeText, [], "FirewallFilterScopeOrLimit");
        var at = asOf.ToUniversalTime();
        var rows = new List<Observation>();
        var indexedRules = rules.Where(rule => rule.Scope == scope).ToLookup(rule => rule.Reference);
        var indexedFilters = filters.Where(filter => filter.Scope == scope).ToLookup(filter => (filter.RuleReference, filter.Family));
        var approved = approvedRules.ToHashSet();
        int invalidFamilies = filters.Count(filter => filter.Scope == scope && approved.Contains(filter.RuleReference) &&
            !Enum.IsDefined(filter.Family));
        bool complete = invalidFamilies == 0;
        if (!complete) Add("firewall.approvedFilters", "rejectedFilterFamilyCount", invalidFamilies, FilterSource, at);
        for (int i = 0; i < approvedRules.Count; i++)
        {
            Guid rule = approvedRules[i];
            string entity = "firewall.approvedRule:" + (i + 1).ToString(CultureInfo.InvariantCulture);
            var variants = indexedRules[rule].Distinct().Take(2).ToArray();
            if (variants.Length != 1 || variants[0].ObservedAt == default ||
                variants[0].ObservedAt > asOf || !Enum.IsDefined(variants[0].Direction) || !Enum.IsDefined(variants[0].Action))
            {
                Add(entity, "ruleCoverage", variants.Length switch {0 => "NotCollected", 1 => "InvalidEvidence", _ => "Ambiguous"}, RuleSource, at);
                complete = false;
                continue;
            }

            var matched = variants[0];
            var captured = matched.ObservedAt.ToUniversalTime();
            Add(entity, "ruleCoverage", "Observed", RuleSource, captured);
            Add(entity, "declaredDirection", matched.Direction.ToString(), RuleSource, captured);
            Add(entity, "declaredAction", matched.Action.ToString(), RuleSource, captured);
            foreach (var family in Families)
            {
                string filterEntity = entity + "." + family;
                var candidates = indexedFilters[(rule, family)].Distinct().Take(2).ToArray();
                string status = candidates.Length == 0 ? "NotCollected" : "Ambiguous";
                string? value = null;
                var filterAt = at;
                if (candidates.Length == 1)
                {
                    var item = candidates[0];
                    if (item.ObservedAt == default || item.ObservedAt > asOf || !Enum.IsDefined(item.State) ||
                        ((item.State == FirewallFilterState.Observed) != item.Category.HasValue) ||
                        (item.Category is { } category && !Applicable(family, category)))
                        status = "InvalidEvidence";
                    else if ((item.ObservedAt - captured).Duration() > TimeSpan.FromMinutes(10))
                        status = "OutsideComparisonWindow";
                    else
                    {
                        status = item.State.ToString();
                        filterAt = item.ObservedAt.ToUniversalTime();
                        value = item.Category?.ToString();
                    }
                }
                complete &= status == "Observed";
                Add(filterEntity, "filterCoverage", status, FilterSource, filterAt);
                Add(filterEntity, "declaredFilterCategory", value, FilterSource, filterAt);
            }
        }
        return new(complete ? RunStatus.Success : RunStatus.Partial, ScopeText, rows.AsReadOnly());

        void Add(string group, string field, object? value, string source, DateTimeOffset time) =>
            rows.Add(new(group, field, value, source, time, ValueStatus: value is null ? "NotCollected" : "Present",
                EvidenceType: "Configured", Classification: DataClassification.Restricted));
    }

    private static bool Applicable(FirewallFilterFamily family, FirewallFilterCategory category) =>
        category == FirewallFilterCategory.AnyDeclared || (family, category) switch
        {
            (FirewallFilterFamily.Address, FirewallFilterCategory.RestrictedAddress) => true,
            (FirewallFilterFamily.Port, FirewallFilterCategory.RestrictedPort) => true,
            (FirewallFilterFamily.Application, FirewallFilterCategory.ApplicationReference) => true,
            (FirewallFilterFamily.Service, FirewallFilterCategory.ServiceReference) => true,
            (FirewallFilterFamily.Protocol, FirewallFilterCategory.Tcp or FirewallFilterCategory.Udp or
                FirewallFilterCategory.Icmp or FirewallFilterCategory.OtherProtocol) => true,
            _ => false
        };
}
