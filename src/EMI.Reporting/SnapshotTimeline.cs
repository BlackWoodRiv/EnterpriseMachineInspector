namespace EMI.Reporting;

/// <summary>Explicitly supplied snapshot ID and time, with no machine identifier or storage path.</summary>
public sealed record SnapshotTimelineEntry(Guid SnapshotId, DateTimeOffset CapturedAt);

public enum SnapshotTimelineState
{
    Ready,
    LimitExceeded,
    InvalidIdentity,
    DuplicateIdentity,
}

public sealed record SnapshotTimeline(SnapshotTimelineState State, IReadOnlyList<SnapshotTimelineEntry> Entries)
{
    public const int MaximumEntries = 512;

    /// <summary>
    /// Orders at most 512 supplied metadata entries by UTC instant, then snapshot ID.
    /// Does not inspect storage, check report integrity, or assert same-machine identity.
    /// Invalid or repeated snapshot IDs reject the entire timeline without returning partial entries.
    /// </summary>
    public static SnapshotTimeline Build(IReadOnlyList<SnapshotTimelineEntry> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);
        if (entries.Count > MaximumEntries)
            return new(SnapshotTimelineState.LimitExceeded, []);

        var seen = new HashSet<Guid>();
        bool invalid = false, duplicate = false;
        foreach (var entry in entries)
        {
            if (entry.SnapshotId == Guid.Empty)
                invalid = true;
            else if (!seen.Add(entry.SnapshotId))
                duplicate = true;
        }

        if (invalid)
            return new(SnapshotTimelineState.InvalidIdentity, []);
        if (duplicate)
            return new(SnapshotTimelineState.DuplicateIdentity, []);

        return new(SnapshotTimelineState.Ready, entries.OrderBy(entry => entry.CapturedAt.UtcDateTime)
            .ThenBy(entry => entry.SnapshotId)
            .Select(entry => entry with { CapturedAt = entry.CapturedAt.ToUniversalTime() })
            .ToArray());
    }
}
