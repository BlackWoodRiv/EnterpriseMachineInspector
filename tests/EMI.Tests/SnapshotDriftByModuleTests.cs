using System.Text.Json;
using EMI.Reporting;

internal static class SnapshotDriftByModuleTests
{
    internal static void Run(Action<bool, string> check)
    {
        static SnapshotFieldDelta Delta(string module, string entity, string field, SnapshotFieldChange change) =>
            new(new(module, entity, field), change);

        var summary = SnapshotDriftByModule.Summarize(new(SnapshotCompatibilityResult.Eligible,
        [
            Delta("40", "ENTITY_SENTINEL", "FIELD_SENTINEL", SnapshotFieldChange.Unknown),
            Delta("02", "ENTITY_SENTINEL", "FIELD_SENTINEL", SnapshotFieldChange.Added),
            Delta("40", "ENTITY_SENTINEL", "second", SnapshotFieldChange.Modified),
            Delta("02", "ENTITY_SENTINEL", "FIELD_SENTINEL", SnapshotFieldChange.Removed),
            Delta("02", "ENTITY_SENTINEL", "third", SnapshotFieldChange.Unchanged),
            Delta("REJECTED_SENTINEL", "ENTITY_SENTINEL", "FIELD_SENTINEL", SnapshotFieldChange.Added),
            Delta("00", "ENTITY_SENTINEL", "FIELD_SENTINEL", SnapshotFieldChange.Added),
            Delta("41", "ENTITY_SENTINEL", "FIELD_SENTINEL", SnapshotFieldChange.Removed),
        ]));

        check(summary.Modules.Select(row => row.ModuleId).SequenceEqual(["02", "40"]),
            "Module drift: catalog IDs only in deterministic order");
        check(summary.RejectedEvidenceRows == 3,
            "Module drift: out-of-catalog rows are counted and not reported as changes");
        check(summary.Modules[0].Counts is { Added: 0, Removed: 0, Unchanged: 1, Ambiguous: 1 },
            "Module drift: duplicate keys remain one ambiguous field within the module");
        check(summary.Modules[1].Counts is { Modified: 1, Unknown: 1, HasUncertainFields: true },
            "Module drift: confirmed changes and uncertainty stay distinguishable");
        check(!JsonSerializer.Serialize(summary).Contains("SENTINEL", StringComparison.Ordinal),
            "Module drift: serialized counts omit entity, field and invalid module identifiers");

        var empty = SnapshotDriftByModule.Summarize(new(SnapshotCompatibilityResult.Eligible, []));
        check(empty.Modules.Count == 0 && empty.RejectedEvidenceRows == 0,
            "Module drift: absent groups do not imply removed modules");

        var blocked = SnapshotDriftByModule.Summarize(new(SnapshotCompatibilityResult.MachineIdentityUnconfirmed,
            [Delta("02", "ENTITY_SENTINEL", "FIELD_SENTINEL", SnapshotFieldChange.Removed)]));
        check(blocked.Compatibility == SnapshotCompatibilityResult.MachineIdentityUnconfirmed &&
            blocked.Modules.Count == 0 && blocked.RejectedEvidenceRows == 0,
            "Module drift: incompatible evidence is not summarized");
    }
}
