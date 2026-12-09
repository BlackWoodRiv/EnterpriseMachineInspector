namespace EMI.Reporting;

public sealed record SnapshotModuleDrift(string ModuleId, SnapshotDriftOverview Counts);

public sealed record SnapshotDriftByModule(
    SnapshotCompatibilityResult Compatibility,
    IReadOnlyList<SnapshotModuleDrift> Modules,
    int RejectedEvidenceRows)
{
    /// <summary>
    /// Groups existing stable-field deltas without retaining entity or field keys.
    /// Only catalog IDs 01–40 can appear in the result. Rejected rows are counted
    /// but never emitted. Missing groups supply no evidence, not removed modules.
    /// </summary>
    public static SnapshotDriftByModule Summarize(SnapshotFieldComparison comparison)
    {
        ArgumentNullException.ThrowIfNull(comparison);
        if (comparison.Compatibility != SnapshotCompatibilityResult.Eligible)
            return new(comparison.Compatibility, [], 0);

        var groups = new SortedDictionary<string, List<SnapshotFieldDelta>>(StringComparer.Ordinal);
        int rejected = 0;
        foreach (var delta in comparison.Fields)
        {
            string id = delta.Key.ModuleId;
            if (!IsCatalogId(id))
            {
                rejected++;
                continue;
            }

            if (!groups.TryGetValue(id, out var fields))
                groups.Add(id, fields = []);
            fields.Add(delta);
        }

        // Reuse the overview's duplicate-key rule rather than double-counting drift.
        SnapshotModuleDrift[] modules = groups.Select(group => new SnapshotModuleDrift(group.Key,
            SnapshotDriftOverview.Summarize(new(comparison.Compatibility, group.Value)))).ToArray();
        return new(comparison.Compatibility, modules, rejected);
    }

    private static bool IsCatalogId(string? id) =>
        id is { Length: 2 } &&
        id[0] is >= '0' and <= '9' && id[1] is >= '0' and <= '9' &&
        string.CompareOrdinal(id, "01") >= 0 && string.CompareOrdinal(id, "40") <= 0;
}
