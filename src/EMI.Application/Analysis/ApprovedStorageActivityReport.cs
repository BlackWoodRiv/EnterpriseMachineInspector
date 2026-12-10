using System.Globalization;
using EMI.Domain;

namespace EMI.Application.Analysis;

public readonly record struct SuppliedStorageCounters(ulong? ReadBytes, ulong? WrittenBytes);
public readonly record struct SuppliedStorageCounterWindow(Guid StartingInstance, Guid EndingInstance, DateTimeOffset Start,
    DateTimeOffset End, SuppliedStorageCounters Before, SuppliedStorageCounters After);
public readonly record struct SuppliedStoragePerformanceEvidence(Guid Scope, Guid Snapshot, Guid Volume,
    DateTimeOffset ObservedAt, SuppliedStorageCoverage Coverage, SuppliedStorageCounterWindow? Window = null);
public readonly record struct SuppliedStorageSnapshotCapture(Guid Scope, Guid Snapshot, Guid Volume,
    DateTimeOffset ObservedAt, SuppliedStorageCoverage Coverage);
public readonly record struct SuppliedExistingStorageSnapshot(Guid Scope, Guid Snapshot, Guid Volume,
    Guid Reference, DateTimeOffset CreatedAt);

/// <summary>Reports independent supplied counter windows and existing snapshot metadata.
/// No measurement workload, snapshot operation, or storage access is performed.</summary>
public static class ApprovedStorageActivityReport
{
    private const int MaximumVolumes = 64, MaximumCaptures = 256, MaximumSnapshots = 512, MaximumSnapshotsPerVolume = 128;
    private const string ScopeText = "Approved supplied counter windows and existing snapshot metadata only. No storage access, workload, or snapshot creation.";
    private const string PerfSource = "Approved supplied same-instance volume counter interval";
    private const string SnapshotSource = "Independent approved supplied existing snapshot inventory";

    public static Collection Project(Guid scope, Guid snapshot, DateTimeOffset asOf,
        IReadOnlyList<Guid> approvedVolumes, IReadOnlyList<SuppliedStoragePerformanceEvidence> performance,
        IReadOnlyList<SuppliedStorageSnapshotCapture> snapshots, IReadOnlyList<SuppliedExistingStorageSnapshot> existing)
    {
        ArgumentNullException.ThrowIfNull(approvedVolumes);
        ArgumentNullException.ThrowIfNull(performance);
        ArgumentNullException.ThrowIfNull(snapshots);
        ArgumentNullException.ThrowIfNull(existing);
        if (scope == Guid.Empty || snapshot == Guid.Empty || asOf == default ||
            approvedVolumes.Count is 0 or > MaximumVolumes ||
            approvedVolumes.Contains(Guid.Empty) || approvedVolumes.Distinct().Count() != approvedVolumes.Count)
            return new(RunStatus.Partial, ScopeText, [], "StorageActivityScopeOrLimit");

        DateTimeOffset reportAt = asOf.ToUniversalTime();
        var rows = new List<Observation>();
        bool performanceLimited = performance.Count > MaximumCaptures;
        bool snapshotsLimited = snapshots.Count > MaximumCaptures || existing.Count > MaximumSnapshots;
        var counters = (performanceLimited ? [] : performance).Where(item => item.Scope == scope && item.Snapshot == snapshot).ToLookup(item => item.Volume);
        var captures = (snapshotsLimited ? [] : snapshots).Where(item => item.Scope == scope && item.Snapshot == snapshot).ToLookup(item => item.Volume);
        var entries = (snapshotsLimited ? [] : existing).Where(item => item.Scope == scope && item.Snapshot == snapshot).ToLookup(item => item.Volume);
        bool complete = true;

        for (int i = 0; i < approvedVolumes.Count; i++)
        {
            Guid volume = approvedVolumes[i];
            string entity = "storage.approvedActivity.volume:" + (i + 1).ToString(CultureInfo.InvariantCulture);
            var variants = counters[volume].Distinct().Take(2).ToArray();
            var perf = variants.Length == 1 ? variants[0] : default;
            string performanceState = performanceLimited ? "LimitExceeded" : variants.Length switch
            {
                0 => "NotCollected",
                2 => "Ambiguous",
                _ when !Valid(perf.ObservedAt, perf.Coverage) ||
                    (perf.Coverage == SuppliedStorageCoverage.Complete && !perf.Window.HasValue) ||
                    ((perf.Coverage is SuppliedStorageCoverage.AccessDenied or SuppliedStorageCoverage.Unavailable) && perf.Window.HasValue)
                    => "InvalidEvidence",
                _ => perf.Coverage.ToString()
            };
            var perfAt = performanceState is "Complete" or "Partial" or "AccessDenied" or "Unavailable"
                ? perf.ObservedAt.ToUniversalTime() : reportAt;
            if ((performanceState is "Complete" or "Partial") && perf.Window is { } window)
            {
                var interval = window.End - window.Start;
                if (window.Start == default || window.End > perf.ObservedAt || interval < TimeSpan.FromSeconds(1) ||
                    interval > TimeSpan.FromMinutes(15) || window.StartingInstance == Guid.Empty ||
                    window.EndingInstance == Guid.Empty)
                    performanceState = "InvalidWindow";
                else if (window.StartingInstance != window.EndingInstance)
                    performanceState = "CounterInstanceChanged";
                else
                {
                    decimal seconds = (decimal)interval.Ticks / TimeSpan.TicksPerSecond;
                    Add(entity, "observedWindowSeconds", seconds, PerfSource, perfAt, "seconds", "Inferred");
                    bool read = Rate("read", window.Before.ReadBytes, window.After.ReadBytes);
                    bool written = Rate("write", window.Before.WrittenBytes, window.After.WrittenBytes);
                    if (!read || !written) performanceState = "Partial";

                    bool Rate(string prefix, ulong? before, ulong? after)
                    {
                        if (before is not { } start || after is not { } end || end < start)
                        {
                            Add(entity, prefix + "CounterCoverage", before is null || after is null ?
                                "NotCollected" : "ResetOrInvalidDelta", PerfSource, perfAt);
                            return false;
                        }
                        Add(entity, prefix + "BytesPerSecond", (end - start) / seconds,
                            PerfSource, perfAt, "bytes/second", "Inferred");
                        return true;
                    }
                }
            }
            Add(entity, "performanceCoverage", performanceState, PerfSource, perfAt);

            var observations = captures[volume].Distinct().Take(2).ToArray();
            var capture = observations.Length == 1 ? observations[0] : default;
            var found = entries[volume].Distinct().ToArray();
            string snapshotState = snapshotsLimited ? "LimitExceeded" : observations.Length switch
            {
                0 when found.Length == 0 => "NotCollected",
                0 => "InvalidEvidence",
                2 => "Ambiguous",
                _ when !Valid(capture.ObservedAt, capture.Coverage) ||
                    ((capture.Coverage is SuppliedStorageCoverage.AccessDenied or SuppliedStorageCoverage.Unavailable) && found.Length > 0) ||
                    found.Any(item => item.Reference == Guid.Empty || item.CreatedAt == default || item.CreatedAt > capture.ObservedAt)
                    => "InvalidEvidence",
                _ when found.Length > MaximumSnapshotsPerVolume => "LimitExceeded",
                _ when found.GroupBy(item => item.Reference).Any(group => group.Count() > 1) => "Ambiguous",
                _ => capture.Coverage.ToString()
            };
            var snapshotAt = snapshotState is "Complete" or "Partial" or "AccessDenied" or "Unavailable"
                ? capture.ObservedAt.ToUniversalTime() : reportAt;
            Add(entity, "existingSnapshotCoverage", snapshotState, SnapshotSource, snapshotAt);
            if (snapshotState == "Complete" || (snapshotState == "Partial" && found.Length > 0))
            {
                Add(entity, "observedSnapshotCount", found.Length, SnapshotSource, snapshotAt, "count");
                if (found.Length > 0)
                {
                    Add(entity, "oldestObservedSnapshotUtc", found.Min(item => item.CreatedAt).ToUniversalTime(), SnapshotSource, snapshotAt);
                    Add(entity, "newestObservedSnapshotUtc", found.Max(item => item.CreatedAt).ToUniversalTime(), SnapshotSource, snapshotAt);
                }
            }

            complete &= performanceState == "Complete" && snapshotState == "Complete";
        }
        return new(complete ? RunStatus.Success : RunStatus.Partial, ScopeText, rows.AsReadOnly(),
            performanceLimited || snapshotsLimited ? "StorageActivityScopeOrLimit" : null);

        bool Valid(DateTimeOffset captured, SuppliedStorageCoverage coverage) =>
            captured != default && captured <= asOf && Enum.IsDefined(coverage);
        void Add(string group, string field, object value, string source, DateTimeOffset at, string? unit = null,
            string evidence = "Observed") => rows.Add(new(group, field, value, source, at, unit,
                ValueStatus: "Present", EvidenceType: evidence, Classification: DataClassification.Restricted));
    }
}
