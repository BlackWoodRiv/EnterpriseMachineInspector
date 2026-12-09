using System.Text.Json;
using EMI.Domain;

namespace EMI.Reporting;

public sealed record SnapshotFieldKey(string ModuleId, string Entity, string Field);

public enum SnapshotFieldChange
{
    Unknown,
    Ambiguous,
    Added,
    Removed,
    Modified,
    Unchanged
}

public sealed record SnapshotFieldDelta(SnapshotFieldKey Key, SnapshotFieldChange Change);

public sealed record SnapshotFieldComparison(
    SnapshotCompatibilityResult Compatibility, IReadOnlyList<SnapshotFieldDelta> Fields);

public static class SnapshotFields
{
    /// <summary>
    /// Compares approved stable OS identity, service configuration, firewall policy, Windows Time settings and bounded runtime registrations. Identifiers remain subject to the destination's data policy.
    /// </summary>
    public static SnapshotFieldComparison CompareStableConfiguration(
        ScanReport baseline, ScanReport current, bool sameMachineConfirmed)
    {
        var comparison = Compare(baseline, current, sameMachineConfirmed,
            SelectStableKeys(baseline).Concat(SelectStableKeys(current)));
        if (comparison.Compatibility != SnapshotCompatibilityResult.Eligible)
            return comparison;
        var sdk = SnapshotSdkRegistrationDeltas.CompareCompatible(baseline, current);
        var certificates = SnapshotCertificateMembershipDeltas.CompareCompatible(baseline, current);
        return sdk.Count + certificates.Count == 0 ? comparison :
            comparison with { Fields = comparison.Fields.Concat(sdk).Concat(certificates).ToArray() };

    }

    private static IEnumerable<SnapshotFieldKey> SelectStableKeys(ScanReport report) =>
        from run in report.Runs
        from field in run.Result.Observations
        where IsStableConfiguration(run.Collector.Id, field)
        select new SnapshotFieldKey(run.Collector.Id, field.Entity, field.Field);

    private static bool IsStableConfiguration(string moduleId, Observation field) => moduleId switch
    {
        "02" => field.Entity == "os" && field.Field is "version" or "architecture" or "firmwareBootMode" or
            "EditionID" or "DisplayVersion" or "CurrentBuild" or "UBR" or "InstallationType" or "ProductName",
        "07" => IsStableFirewallPolicySetting(field.Entity, field.Field),
        "09" => !string.IsNullOrWhiteSpace(field.Entity) &&
            field.Field is "displayName" or "startMode" or "delayedAutomaticStart",
        "38" => IsStableTimeSetting(field.Entity, field.Field),
        _ => false
    };

    private static bool IsStableFirewallPolicySetting(string entity, string field) =>
        entity is "firewall.policy.domain" or "firewall.policy.private" or "firewall.policy.public" &&
        field is "firewallEnabled" or "defaultInboundBlocked" or "defaultOutboundBlocked";

    private static bool HasCanonicalFirewallPolicyShape(Observation observation) =>
        observation is { Classification: DataClassification.Internal, EvidenceType: "Configured", Unit: null } &&
        observation.Source is "Supplied firewall Group Policy" or "Supplied firewall local policy";

    private static bool IsStableTimeSetting(string entity, string field) =>
        entity is "windowsTime.local" or "windowsTime.policy" &&
        (field is "configuredSyncModeClassification" or "specialPollInterval" ||
            (entity == "windowsTime.local" && field == "ntpClientEnabled"));

    /// <summary>
    /// Compares caller-selected stable fields from compatible snapshots. The result
    /// contains only keys and change states. Callers must classify selected identifiers
    /// for the destination and exclude transient or sensitive fields before comparing.
    /// </summary>
    public static SnapshotFieldComparison Compare(
        ScanReport baseline, ScanReport current, bool sameMachineConfirmed, IEnumerable<SnapshotFieldKey> fields)
    {
        var coverage = SnapshotModuleCoverage.Compare(baseline, current, sameMachineConfirmed);
        if (coverage.Compatibility != SnapshotCompatibilityResult.Eligible)
            return new(coverage.Compatibility, []);

        var moduleCoverage = coverage.Modules.ToDictionary(module => module.ModuleId, StringComparer.Ordinal);
        var selected = fields.Distinct().ToArray();
        var selectedKeys = selected.ToHashSet();
        var before = IndexFields(baseline, selectedKeys);
        var after = IndexFields(current, selectedKeys);

        var changes = new SnapshotFieldDelta[selected.Length];
        for (int i = 0; i < selected.Length; i++)
        {
            var key = selected[i];
            changes[i] = new(key, CompareField(key, before[key], after[key], moduleCoverage.GetValueOrDefault(key.ModuleId)));
        }

        return new(coverage.Compatibility, changes);
    }

    private static ILookup<SnapshotFieldKey, FieldEvidence> IndexFields(
        ScanReport report, HashSet<SnapshotFieldKey> selected)
    {
        return report.Runs.SelectMany(run => run.Result.Observations.Select(observation => new FieldEvidence(
                new SnapshotFieldKey(run.Collector.Id, observation.Entity, observation.Field),
                run.Collector.Version, observation)))
            .Where(item => selected.Contains(item.Key))
            .ToLookup(item => item.Key);
    }

    private static SnapshotFieldChange CompareField(
        SnapshotFieldKey key, IEnumerable<FieldEvidence> baseline, IEnumerable<FieldEvidence> current,
        ModuleCoveragePair? coverage)
    {
        var before = baseline.Take(2).ToArray();
        var after = current.Take(2).ToArray();
        if (before.Length > 1 || after.Length > 1)
            return SnapshotFieldChange.Ambiguous;

        var oldField = before.SingleOrDefault();
        var newField = after.SingleOrDefault();
        JsonElement? oldValue = ReadValue(oldField);
        JsonElement? newValue = ReadValue(newField);

        bool timePolicy = key is { ModuleId: "38", Entity: "windowsTime.policy" } && IsStableTimeSetting(key.Entity, key.Field);
        bool firewallPolicy = key.ModuleId == "07" && IsStableFirewallPolicySetting(key.Entity, key.Field);
        if (timePolicy || firewallPolicy)
        {
            // Policy absence must be explicitly observed at the same source with matching coverage.
            if (oldField is null || newField is null || !SameFieldSource(oldField, newField) ||
                coverage is not { BaselineStatus: RunStatus.Success or RunStatus.Partial,
                    CurrentStatus: RunStatus.Success or RunStatus.Partial })
                return SnapshotFieldChange.Unknown;
            if (firewallPolicy && (!HasCanonicalFirewallPolicyShape(oldField.Observation) ||
                !HasCanonicalFirewallPolicyShape(newField.Observation)))
                return SnapshotFieldChange.Unknown;
            bool wasMissing = timePolicy ? IsExplicitlyMissingTimeSetting(oldField.Observation)
                : oldField.Observation is { ValueStatus: "Missing", Value: null };
            bool isMissing = timePolicy ? IsExplicitlyMissingTimeSetting(newField.Observation)
                : newField.Observation is { ValueStatus: "Missing", Value: null };
            if ((wasMissing || isMissing) && coverage.Comparison != ModuleCoverageComparison.Complete)
                return SnapshotFieldChange.Unknown;
            if (wasMissing && newValue.HasValue)
                return SnapshotFieldChange.Added;
            if (isMissing && oldValue.HasValue)
                return SnapshotFieldChange.Removed;
            if (wasMissing && isMissing)
                return SnapshotFieldChange.Unchanged;
        }

        bool completeCoverage = coverage?.Comparison == ModuleCoverageComparison.Complete;
        if (oldField is null)
            return completeCoverage && newValue.HasValue ? SnapshotFieldChange.Added : SnapshotFieldChange.Unknown;
        if (newField is null)
            return completeCoverage && oldValue.HasValue ? SnapshotFieldChange.Removed : SnapshotFieldChange.Unknown;

        if (!oldValue.HasValue || !newValue.HasValue || !SameFieldSource(oldField, newField))
            return SnapshotFieldChange.Unknown;

        return JsonElement.DeepEquals(oldValue.Value, newValue.Value)
            ? SnapshotFieldChange.Unchanged
            : SnapshotFieldChange.Modified;
    }

    private static bool SameFieldSource(FieldEvidence left, FieldEvidence right) =>
        !string.IsNullOrWhiteSpace(left.Version) && left.Version == right.Version &&
        !string.IsNullOrWhiteSpace(left.Observation.Source) && left.Observation.Source == right.Observation.Source &&
        left.Observation.Unit == right.Observation.Unit && left.Observation.EvidenceType == right.Observation.EvidenceType;

    private static bool IsExplicitlyMissingTimeSetting(Observation observation) =>
        observation is { Classification: DataClassification.Internal, ValueStatus: "Missing", Value: null } &&
        (observation.Field == "configuredSyncModeClassification"
            ? observation is { EvidenceType: "Inferred", Unit: null }
            : observation is { EvidenceType: "Configured", Unit: "seconds" });

    private static JsonElement? ReadValue(FieldEvidence? evidence)
    {
        if (evidence?.Observation is not { ValueStatus: "Present", Value: { } value } observation ||
            string.IsNullOrWhiteSpace(observation.Source))
            return null;

        if (evidence.Key.ModuleId == "07" && IsStableFirewallPolicySetting(evidence.Key.Entity, evidence.Key.Field))
            return !HasCanonicalFirewallPolicyShape(observation) ? null : value switch
            {
                bool configured => JsonSerializer.SerializeToElement(configured, ReportWriter.Json),
                JsonElement { ValueKind: JsonValueKind.True or JsonValueKind.False } element => element,
                _ => null
            };

        if (evidence.Key.ModuleId == "38" && IsStableTimeSetting(evidence.Key.Entity, evidence.Key.Field))
            return ReadStableTimeSetting(observation, value);

        return value switch
        {
            JsonElement { ValueKind: JsonValueKind.String or JsonValueKind.Number or
                JsonValueKind.True or JsonValueKind.False } element => element,
            double number when double.IsFinite(number) => JsonSerializer.SerializeToElement(number, ReportWriter.Json),
            float number when float.IsFinite(number) => JsonSerializer.SerializeToElement(number, ReportWriter.Json),
            string or bool or byte or sbyte or short or ushort or int or uint or long or ulong or decimal or
                DateTime or DateTimeOffset => JsonSerializer.SerializeToElement(value, ReportWriter.Json),
            _ => null
        };
    }

    private static JsonElement? ReadStableTimeSetting(Observation observation, object value)
    {
        if (observation.Classification != DataClassification.Internal)
            return null;
        if (observation.Field == "configuredSyncModeClassification")
        {
            string? mode = value switch
            {
                string text => text,
                JsonElement { ValueKind: JsonValueKind.String } element => element.GetString(),
                _ => null
            };
            return observation.EvidenceType == "Inferred" && observation.Unit is null &&
                mode is "NoSync" or "NTP" or "NT5DS" or "AllSync"
                ? JsonSerializer.SerializeToElement(mode, ReportWriter.Json)
                : null;
        }

        string? expectedUnit = observation.Field == "specialPollInterval" ? "seconds" : null;
        if (observation.Unit != expectedUnit || observation.EvidenceType != "Configured")
            return null;
        uint? number = value switch
        {
            uint dword => dword,
            JsonElement { ValueKind: JsonValueKind.Number } element when element.TryGetUInt32(out uint parsed) => parsed,
            _ => null
        };
        return number is { } valid ? JsonSerializer.SerializeToElement(valid, ReportWriter.Json) : null;
    }

    private sealed record FieldEvidence(SnapshotFieldKey Key, string Version, Observation Observation);
}
