using System.Globalization;
using EMI.Domain;

namespace EMI.Application.Analysis;

public enum SuppliedFirewallPolicyOrigin { ThirdPartyAdapter, WindowsPolicy }
public enum SuppliedAdapterPolicyCoverage { Complete, Partial, AccessDenied, Unavailable }
public readonly record struct SuppliedAdapterPolicyCounts(int Allow, int Block, int Unclassified);
public readonly record struct SuppliedAdapterPolicy(Guid Scope, Guid Snapshot, Guid Provider,
    SuppliedFirewallPolicyOrigin Origin, int SchemaVersion, DateTimeOffset ObservedAt,
    SuppliedAdapterPolicyCoverage Coverage, SuppliedAdapterPolicyCounts? Counts = null);

/// <summary>Projects already-supplied third-party declarations under normalized adapter contract v1.
/// This is not a vendor compatibility list and does not read policy or exercise connections.</summary>
public static class ApprovedThirdPartyFirewallPolicy
{
    private const int MaxProviders = 16, MaxRecords = 64, MaxRuleCount = 100_000;
    private const string Source = "Approved supplied third-party firewall policy declaration";
    private const string ScopeText = "Third-party policy declarations only, separate from Windows policy. Declared allow is not evidence of enforcement, exposure, or reachability.";

    public static Collection Project(Guid scope, Guid snapshot, DateTimeOffset asOf,
        IReadOnlyList<Guid> approvedProviders, IReadOnlyList<SuppliedAdapterPolicy> input)
    {
        ArgumentNullException.ThrowIfNull(approvedProviders);
        ArgumentNullException.ThrowIfNull(input);
        if (scope == Guid.Empty || snapshot == Guid.Empty || asOf == default ||
            approvedProviders.Count is 0 or > MaxProviders || input.Count > MaxRecords ||
            approvedProviders.Contains(Guid.Empty) || approvedProviders.Distinct().Count() != approvedProviders.Count)
            return new(RunStatus.Partial, ScopeText, [], "ThirdPartyPolicyScopeOrLimit");

        DateTimeOffset reportAt = asOf.ToUniversalTime();
        var rows = new List<Observation>();
        var providers = approvedProviders.ToHashSet();
        var scoped = input.Where(e => e.Scope == scope && e.Snapshot == snapshot && providers.Contains(e.Provider))
            .ToLookup(e => e.Provider);
        bool complete = true;
        for (int i = 0; i < approvedProviders.Count; i++)
        {
            string entity = "firewall.approvedThirdPartyPolicy:" + (i + 1).ToString(CultureInfo.InvariantCulture);
            var records = scoped[approvedProviders[i]];
            var thirdParty = records.Where(e => e.Origin == SuppliedFirewallPolicyOrigin.ThirdPartyAdapter)
                .Distinct().Take(2).ToArray();
            var entry = thirdParty.Length == 1 ? thirdParty[0] : default;
            string state = records.Any(e => !Enum.IsDefined(e.Origin)) ? "UnsupportedOrigin" : thirdParty.Length switch
            {
                0 => "NotCollected",
                2 => "Ambiguous",
                _ when entry.SchemaVersion != 1 => "UnsupportedSchema",
                _ when entry.ObservedAt == default || entry.ObservedAt > asOf ||
                    !Enum.IsDefined(entry.Coverage) => "InvalidEvidence",
                _ when entry.Counts.HasValue != (entry.Coverage is SuppliedAdapterPolicyCoverage.Complete or SuppliedAdapterPolicyCoverage.Partial) ||
                    (entry.Counts is { } counts && !ValidCounts(counts)) => "InvalidEvidence",
                _ => entry.Coverage.ToString()
            };
            bool hasCounts = state is "Complete" or "Partial";
            bool accepted = hasCounts || state is "AccessDenied" or "Unavailable";
            DateTimeOffset at = accepted ? entry.ObservedAt.ToUniversalTime() : reportAt;
            Add(entity, "policyCoverage", state, at);
            if (hasCounts && entry.Counts is { } numbers)
            {
                Add(entity, "declaredAllowCount", numbers.Allow, at);
                Add(entity, "declaredBlockCount", numbers.Block, at);
                Add(entity, "declaredUnclassifiedCount", numbers.Unclassified, at);
            }
            complete &= state == "Complete";
        }
        return new(complete ? RunStatus.Success : RunStatus.Partial, ScopeText, rows.AsReadOnly());

        void Add(string group, string field, object value, DateTimeOffset at) =>
            rows.Add(new(group, field, value, Source, at, ValueStatus: "Present",
                EvidenceType: "Configured", Classification: DataClassification.Restricted));
    }

    private static bool ValidCounts(SuppliedAdapterPolicyCounts counts) =>
        counts.Allow >= 0 && counts.Block >= 0 && counts.Unclassified >= 0 &&
        (long)counts.Allow + counts.Block + counts.Unclassified <= MaxRuleCount;
}
