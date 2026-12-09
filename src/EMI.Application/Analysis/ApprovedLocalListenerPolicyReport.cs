using System.Globalization;
using EMI.Domain;

namespace EMI.Application.Analysis;

public enum SuppliedLocalListenerState { Observed, NotSeenInCompleteSnapshot, AccessDenied, Unavailable }
public enum SuppliedListenerAssociationState { Declared, NotCollected, AccessDenied }
public readonly record struct ApprovedListenerPolicyPair(Guid Listener, Guid Rule);
public readonly record struct SuppliedLocalListener(Guid Scope, Guid Snapshot, Guid Listener,
    DateTimeOffset ObservedAt, SuppliedLocalListenerState State);
public readonly record struct SuppliedListenerPolicy(Guid Scope, Guid Snapshot, ApprovedListenerPolicyPair Pair,
    DateTimeOffset ObservedAt, SuppliedListenerAssociationState State, SuppliedFirewallAction? Action = null);

/// <summary>Correlates a supplied association with independent local evidence, without host or network queries.</summary>
public static class ApprovedLocalListenerPolicyReport
{
    private const int MaximumPairs = 64, MaximumRows = 256;
    private static readonly TimeSpan ComparisonWindow = TimeSpan.FromMinutes(10);
    private const string ScopeText = "Approved supplied local listener and firewall declarations only. Matches do not prove enforcement, remote reachability, or service identity.";
    private const string ListenerSource = "Independent approved supplied local listener snapshot";
    private const string PolicySource = "Approved supplied firewall association declaration";

    public static Collection Project(Guid scope, Guid snapshot, DateTimeOffset asOf,
        IReadOnlyList<ApprovedListenerPolicyPair> approvedPairs, IReadOnlyList<SuppliedLocalListener> listeners,
        IReadOnlyList<SuppliedListenerPolicy> associations)
    {
        ArgumentNullException.ThrowIfNull(approvedPairs);
        ArgumentNullException.ThrowIfNull(listeners);
        ArgumentNullException.ThrowIfNull(associations);
        if (scope == Guid.Empty || snapshot == Guid.Empty || asOf == default ||
            approvedPairs.Count is 0 or > MaximumPairs || listeners.Count > MaximumRows || associations.Count > MaximumRows ||
            approvedPairs.Any(pair => pair.Listener == Guid.Empty || pair.Rule == Guid.Empty) ||
            approvedPairs.Distinct().Count() != approvedPairs.Count)
            return new(RunStatus.Partial, ScopeText, [], "ListenerPolicyScopeOrLimit");

        DateTimeOffset reportAt = asOf.ToUniversalTime();
        var rows = new List<Observation>();
        var byListener = listeners.Where(s => s.Scope == scope && s.Snapshot == snapshot).ToLookup(s => s.Listener);
        var byPair = associations.Where(s => s.Scope == scope && s.Snapshot == snapshot).ToLookup(s => s.Pair);
        bool complete = true;

        for (int i = 0; i < approvedPairs.Count; i++)
        {
            var key = approvedPairs[i];
            string entity = "remoteAccess.approvedAssociation:" + (i + 1).ToString(CultureInfo.InvariantCulture);
            var observed = byListener[key.Listener].Distinct().Take(2).ToArray();
            var declared = byPair[key].Distinct().Take(2).ToArray();
            var listener = observed.Length == 1 ? observed[0] : default;
            var policy = declared.Length == 1 ? declared[0] : default;
            string local = observed.Length switch
            {
                0 => "NotCollected",
                2 => "Ambiguous",
                _ when !ValidTime(listener.ObservedAt) || !Enum.IsDefined(listener.State) => "InvalidEvidence",
                _ => listener.State.ToString()
            };
            string rule = declared.Length switch
            {
                0 => "NotCollected",
                2 => "Ambiguous",
                _ when !ValidTime(policy.ObservedAt) || !Enum.IsDefined(policy.State) ||
                    ((policy.State == SuppliedListenerAssociationState.Declared) != policy.Action.HasValue) ||
                    (policy.Action.HasValue && !Enum.IsDefined(policy.Action.Value)) => "InvalidEvidence",
                _ => policy.State.ToString()
            };
            bool localComparable = local is "Observed" or "NotSeenInCompleteSnapshot";
            bool declaredPolicy = rule == "Declared";
            DateTimeOffset localAt = observed.Length == 1 && local != "InvalidEvidence"
                ? listener.ObservedAt.ToUniversalTime() : reportAt;
            DateTimeOffset ruleAt = declared.Length == 1 && rule != "InvalidEvidence"
                ? policy.ObservedAt.ToUniversalTime() : reportAt;
            string pairing = !localComparable || !declaredPolicy ? "MissingComparableEvidence" :
                (localAt - ruleAt).Duration() > ComparisonWindow ? "OutsideComparisonWindow" :
                local == "Observed" ? "DeclaredAssociationWithObservedLocalListener" :
                "DeclaredAssociationWithoutListenerInCompleteSnapshot";
            Add(entity, "localListenerEvidence", local, ListenerSource, localAt, "Observed");
            Add(entity, "declaredAssociationEvidence", rule, PolicySource, ruleAt, "Configured");
            if (declaredPolicy)
                Add(entity, "declaredFirewallAction", policy.Action!.Value.ToString(), PolicySource, ruleAt, "Configured");
            Add(entity, "correlationStatus", pairing, "Approved supplied association comparison", reportAt, "Inferred");
            complete &= pairing is "DeclaredAssociationWithObservedLocalListener" or
                "DeclaredAssociationWithoutListenerInCompleteSnapshot";
        }

        return new(complete ? RunStatus.Success : RunStatus.Partial, ScopeText, rows.AsReadOnly());

        bool ValidTime(DateTimeOffset captured) => captured != default && captured <= asOf;
        void Add(string group, string field, string value, string source, DateTimeOffset at, string evidence) =>
            rows.Add(new(group, field, value, source, at, ValueStatus: "Present",
                EvidenceType: evidence, Classification: DataClassification.Restricted));
    }
}
