using EMI.Domain;

namespace EMI.Reporting;

public enum CanonicalPolicyField
{
    WindowsTimeMode, WindowsTimePollInterval,
    FirewallDomainEnabled, FirewallDomainInboundBlocked, FirewallDomainOutboundBlocked,
    FirewallPrivateEnabled, FirewallPrivateInboundBlocked, FirewallPrivateOutboundBlocked,
    FirewallPublicEnabled, FirewallPublicInboundBlocked, FirewallPublicOutboundBlocked
}

/// <summary>Compares explicitly approved canonical keys and emits change states, never original values.</summary>
public static class AuthorizedPolicyDriftReport
{
    private static readonly IReadOnlyDictionary<CanonicalPolicyField, SnapshotFieldKey> Keys =
        new Dictionary<CanonicalPolicyField, SnapshotFieldKey>
        {
            [CanonicalPolicyField.WindowsTimeMode] = new("38", "windowsTime.policy", "configuredSyncModeClassification"),
            [CanonicalPolicyField.WindowsTimePollInterval] = new("38", "windowsTime.policy", "specialPollInterval"),
            [CanonicalPolicyField.FirewallDomainEnabled] = new("07", "firewall.policy.domain", "firewallEnabled"),
            [CanonicalPolicyField.FirewallDomainInboundBlocked] = new("07", "firewall.policy.domain", "defaultInboundBlocked"),
            [CanonicalPolicyField.FirewallDomainOutboundBlocked] = new("07", "firewall.policy.domain", "defaultOutboundBlocked"),
            [CanonicalPolicyField.FirewallPrivateEnabled] = new("07", "firewall.policy.private", "firewallEnabled"),
            [CanonicalPolicyField.FirewallPrivateInboundBlocked] = new("07", "firewall.policy.private", "defaultInboundBlocked"),
            [CanonicalPolicyField.FirewallPrivateOutboundBlocked] = new("07", "firewall.policy.private", "defaultOutboundBlocked"),
            [CanonicalPolicyField.FirewallPublicEnabled] = new("07", "firewall.policy.public", "firewallEnabled"),
            [CanonicalPolicyField.FirewallPublicInboundBlocked] = new("07", "firewall.policy.public", "defaultInboundBlocked"),
            [CanonicalPolicyField.FirewallPublicOutboundBlocked] = new("07", "firewall.policy.public", "defaultOutboundBlocked")
        };

    public static Collection Project(ScanReport baseline, ScanReport current, bool sameMachineConfirmed,
        IReadOnlyList<CanonicalPolicyField> authorizedFields, DateTimeOffset projectedAt)
    {
        ArgumentNullException.ThrowIfNull(baseline);
        ArgumentNullException.ThrowIfNull(current);
        ArgumentNullException.ThrowIfNull(authorizedFields);
        if (authorizedFields.Count > Keys.Count)
            throw new ArgumentOutOfRangeException(nameof(authorizedFields));
        if (authorizedFields.Any(field => !Keys.ContainsKey(field)) || authorizedFields.Distinct().Count() != authorizedFields.Count)
            throw new ArgumentException("Expected a unique set of canonical, explicitly authorized policy keys.", nameof(authorizedFields));

        var selected = authorizedFields.Order().ToArray();
        const string entity = "policy.drift";
        const string source = "Scoped canonical policy comparison";
        var at = projectedAt.ToUniversalTime();
        Observation Field(string field, object value, string? unit = null) =>
            new(entity, field, value, source, at, unit, EvidenceType: "Inferred", Classification: DataClassification.Restricted);

        if (selected.Length == 0)
            return new(RunStatus.Skipped, "No policy fields were explicitly approved.", [Field("approvedFieldCount", 0, "count")]);

        var selection = selected.ToDictionary(field => Keys[field]);
        var delta = SnapshotFields.Compare(baseline, current, sameMachineConfirmed, selection.Keys);
        var observations = new List<Observation>
        {
            Field("comparisonEligibility", delta.Compatibility.ToString()),
            Field("approvedFieldCount", selected.Length, "count"),
            Field("comparedFieldCount", delta.Fields.Count, "count")
        };
        bool allKnown = delta.Compatibility == SnapshotCompatibilityResult.Eligible && delta.Fields.Count == selected.Length;
        foreach (var item in delta.Fields)
        {
            allKnown &= item.Change is not (SnapshotFieldChange.Unknown or SnapshotFieldChange.Ambiguous);
            observations.Add(Field(selection[item.Key].ToString(), item.Change.ToString()));
        }
        return new(allKnown ? RunStatus.Success : RunStatus.Partial,
            "Approved canonical policy change states only; original values and unapproved fields are excluded.",
            observations.AsReadOnly());
    }
}
