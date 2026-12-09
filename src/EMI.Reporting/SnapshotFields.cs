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
    /// Compares the stable OS identity and service configuration fields supported by
    /// this reporting version. Identifiers remain subject to the destination's data policy.
    /// </summary>
    public static SnapshotFieldComparison CompareStableConfiguration(
        ScanReport baseline, ScanReport current, bool sameMachineConfirmed) =>
        Compare(baseline, current, sameMachineConfirmed, SelectStableKeys(baseline).Concat(SelectStableKeys(current)));

    private static IEnumerable<SnapshotFieldKey> SelectStableKeys(ScanReport report) =>
        from run in report.Runs
        from field in run.Result.Observations
        where IsStableConfiguration(run.Collector.Id, field)
        select new SnapshotFieldKey(run.Collector.Id, field.Entity, field.Field);

    private static bool IsStableConfiguration(string moduleId, Observation field) => moduleId switch
    {
        "02" => field.Entity == "os" && field.Field is "version" or "architecture" or "firmwareBootMode" or
            "EditionID" or "DisplayVersion" or "CurrentBuild" or "UBR" or "InstallationType" or "ProductName",
        "09" => !string.IsNullOrWhiteSpace(field.Entity) &&
            field.Field is "displayName" or "startMode" or "delayedAutomaticStart",
        _ => false
    };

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
            changes[i] = new(key, CompareField(before[key], after[key],
                moduleCoverage.GetValueOrDefault(key.ModuleId)?.Comparison == ModuleCoverageComparison.Complete));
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
        IEnumerable<FieldEvidence> baseline, IEnumerable<FieldEvidence> current, bool completeCoverage)
    {
        var before = baseline.Take(2).ToArray();
        var after = current.Take(2).ToArray();
        if (before.Length > 1 || after.Length > 1)
            return SnapshotFieldChange.Ambiguous;

        var oldField = before.SingleOrDefault();
        var newField = after.SingleOrDefault();
        JsonElement? oldValue = ReadValue(oldField?.Observation);
        JsonElement? newValue = ReadValue(newField?.Observation);

        if (oldField is null)
            return completeCoverage && newValue.HasValue ? SnapshotFieldChange.Added : SnapshotFieldChange.Unknown;
        if (newField is null)
            return completeCoverage && oldValue.HasValue ? SnapshotFieldChange.Removed : SnapshotFieldChange.Unknown;

        if (!oldValue.HasValue || !newValue.HasValue ||
            string.IsNullOrWhiteSpace(oldField.Version) || oldField.Version != newField.Version ||
            oldField.Observation.Source != newField.Observation.Source ||
            oldField.Observation.Unit != newField.Observation.Unit ||
            oldField.Observation.EvidenceType != newField.Observation.EvidenceType)
            return SnapshotFieldChange.Unknown;

        return JsonElement.DeepEquals(oldValue.Value, newValue.Value)
            ? SnapshotFieldChange.Unchanged
            : SnapshotFieldChange.Modified;
    }

    private static JsonElement? ReadValue(Observation? observation)
    {
        if (observation is not { ValueStatus: "Present", Value: { } value } ||
            string.IsNullOrWhiteSpace(observation.Source))
            return null;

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

    private sealed record FieldEvidence(SnapshotFieldKey Key, string Version, Observation Observation);
}
