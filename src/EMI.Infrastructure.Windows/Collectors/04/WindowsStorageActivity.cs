using System.Globalization;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Passive local performance counters and existing VSS metadata only.
/// No workload, snapshot operations, paths or snapshot identifiers are returned.</summary>
internal static class WindowsStorageActivity
{
    private const int Limit = WindowsCpuDimmInventory.MaximumRows;
    private const string PerfSource = "Local WMI Win32_PerfRawData_PerfDisk_PhysicalDisk";
    private const string VssSource = "Local WMI Win32_ShadowCopy (existing metadata)";
    internal sealed record Counter(string? Instance, ulong? Timestamp, ulong? Frequency,
        ulong? Read, ulong? Write, ulong? Timer, ulong? Transfers, ulong? Queue);
    internal sealed record Snapshot(DateTimeOffset? Created, bool? Persistent, bool? ClientAccessible);

    internal static async Task<IReadOnlyList<Observation>> ReadAsync(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!OperatingSystem.IsWindows()) return [];
        var before = ReadCounters(token);
        if (before.Coverage is "Observed" or "Partial" && before.Rows.Count > 0)
            await Task.Delay(TimeSpan.FromSeconds(1), token).ConfigureAwait(false);
        var after = before.Coverage is "Observed" or "Partial" && before.Rows.Count > 0
            ? ReadCounters(token) : new WindowsCpuDimmInventory.Sample<Counter>("NotCollected", []);
        var perfAt = DateTimeOffset.UtcNow;
        token.ThrowIfCancellationRequested();
        var snapshots = WindowsCpuDimmInventory.Query<Snapshot>(
            "SELECT InstallDate, Persistent, ClientAccessible FROM Win32_ShadowCopy",
            r => new Snapshot(ParseDate((object?)r.InstallDate), (object?)r.Persistent as bool?,
                (object?)r.ClientAccessible as bool?), token);
        return Project(before, after, snapshots, perfAt, DateTimeOffset.UtcNow, token);
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static WindowsCpuDimmInventory.Sample<Counter> ReadCounters(CancellationToken token) =>
        WindowsCpuDimmInventory.Query<Counter>(
            "SELECT Name, Timestamp_PerfTime, Frequency_PerfTime, DiskReadBytesPerSec, DiskWriteBytesPerSec, AvgDiskSecPerTransfer, AvgDiskSecPerTransfer_Base, CurrentDiskQueueLength FROM Win32_PerfRawData_PerfDisk_PhysicalDisk",
            r => new Counter(Instance((object?)r.Name), Unsigned((object?)r.Timestamp_PerfTime),
                Unsigned((object?)r.Frequency_PerfTime), Unsigned((object?)r.DiskReadBytesPerSec),
                Unsigned((object?)r.DiskWriteBytesPerSec), Unsigned((object?)r.AvgDiskSecPerTransfer),
                Unsigned((object?)r.AvgDiskSecPerTransfer_Base), Unsigned((object?)r.CurrentDiskQueueLength)), token);

    internal static string? Instance(object? raw) => raw is string s && s.Length is > 0 and <= 256 &&
        !string.IsNullOrWhiteSpace(s) && !s.Any(char.IsControl) ? s : null;
    internal static ulong? Unsigned(object? raw) => raw switch
    {
        ulong n => n, long n when n >= 0 => (ulong)n, uint n => n, int n when n >= 0 => (ulong)n,
        ushort n => n, short n when n >= 0 => (ulong)n, byte n => n,
        string s when s.Length is > 0 and <= 20 &&
            ulong.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out ulong n) => n,
        _ => null
    };

    // DMTF datetime uses a signed offset in minutes; unknown fields or offsets are not guessed.
    internal static DateTimeOffset? ParseDate(object? raw)
    {
        if (raw is not string s || s.Length != 25 || s[14] != '.' ||
            s[21] is not ('+' or '-') || !s.Take(21).Where((_, i) => i != 14).All(char.IsAsciiDigit) ||
            !s.AsSpan(22).ToString().All(char.IsAsciiDigit) ||
            !DateTime.TryParseExact(s[..21], "yyyyMMddHHmmss.ffffff", CultureInfo.InvariantCulture,
                DateTimeStyles.None, out DateTime local) ||
            !int.TryParse(s.AsSpan(22), NumberStyles.None, CultureInfo.InvariantCulture, out int minutes) ||
            minutes > 840) return null;
        try { return new DateTimeOffset(local, TimeSpan.FromMinutes(s[21] == '-' ? -minutes : minutes)).ToUniversalTime(); }
        catch (ArgumentException) { return null; }
    }

    internal static IReadOnlyList<Observation> Project(WindowsCpuDimmInventory.Sample<Counter> before,
        WindowsCpuDimmInventory.Sample<Counter> after, WindowsCpuDimmInventory.Sample<Snapshot> snapshots,
        DateTimeOffset perfAt, DateTimeOffset snapshotAt, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var rows = new List<Observation>();
        var first = Bounded(before);
        var second = Bounded(after);
        var existing = Bounded(snapshots);
        Add("storage:activity:performance", "firstSampleCoverage", Coverage(before), PerfSource, perfAt);
        Add("storage:activity:performance", "secondSampleCoverage", Coverage(after), PerfSource, perfAt);
        Add("storage:activity:performance", "observedInstanceCount", Usable(after) ? second.Length : null,
            PerfSource, perfAt, "count", Usable(after) ? Coverage(after) == "Observed" ? "Present" : "Partial" : Missing(after));
        var index = first.Where(x => x.Instance is not null).ToLookup(x => x.Instance!, StringComparer.Ordinal);
        for (int i = 0; i < second.Length; i++)
        {
            token.ThrowIfCancellationRequested();
            var end = second[i];
            string id = FormattableString.Invariant($"storage:activity:counter:{i + 1}");
            Add(id, "instanceKind", end.Instance == "_Total" ? "Aggregate" : "ProviderInstance", PerfSource, perfAt);
            Add(id, "currentQueueLength", end.Queue, PerfSource, perfAt, "count");
            var candidates = end.Instance is not null ? index[end.Instance].Take(2).ToArray() : [];
            Counter? start = candidates.Length == 1 ? candidates[0] : null;
            decimal? seconds = start is not null ? Seconds(start, end) : null;
            string state = Coverage(before) != "Observed" || Coverage(after) != "Observed" ? "PartialSource" :
                end.Instance is null || second.Count(x => x.Instance == end.Instance) != 1 || candidates.Length != 1
                    ? "InstanceNotUniquelyMatched" : seconds is null ? "InvalidCounterWindow" : "ComparableProviderInstance";
            Add(id, "windowCoverage", state, PerfSource, perfAt, evidence: "Inferred");
            bool comparable = state == "ComparableProviderInstance";
            Add(id, "sampleSeconds", comparable ? seconds : null, PerfSource, perfAt, "seconds",
                comparable ? "Present" : state, "Inferred");
            Rate("readBytesPerSecond", start?.Read, end.Read);
            Rate("writeBytesPerSecond", start?.Write, end.Write);
            var timerDelta = Delta(start?.Timer, end.Timer);
            var transferDelta = Delta(start?.Transfers, end.Transfers);
            decimal? latency = comparable && timerDelta.HasValue && transferDelta is > 0
                ? 1000m * timerDelta.Value / end.Frequency!.Value / transferDelta.Value : null;
            string latencyStatus = !comparable ? state : latency.HasValue ? "Present" :
                transferDelta == 0 ? "NoTransfers" : "MissingOrResetCounter";
            Add(id, "averageTransferLatencyMilliseconds", latency, PerfSource, perfAt, "ms",
                latencyStatus, "Inferred");

            void Rate(string field, ulong? a, ulong? b)
            {
                var delta = Delta(a, b);
                decimal? rate = comparable && delta.HasValue ? delta.Value / seconds!.Value : null;
                Add(id, field, rate, PerfSource, perfAt, "bytes/second",
                    !comparable ? state : rate.HasValue ? "Present" : "MissingOrResetCounter", "Inferred");
            }
        }

        Add("storage:activity:snapshots", "inventoryCoverage", Coverage(snapshots), VssSource, snapshotAt);
        Add("storage:activity:snapshots", "observedSnapshotCount", Usable(snapshots) ? existing.Length : null,
            VssSource, snapshotAt, "count", Usable(snapshots) ? Coverage(snapshots) == "Observed" ? "Present" : "Partial" : Missing(snapshots));
        for (int i = 0; i < existing.Length; i++)
        {
            token.ThrowIfCancellationRequested();
            var s = existing[i];
            string id = FormattableString.Invariant($"storage:activity:snapshot:{i + 1}");
            Add(id, "createdUtc", s.Created is { } created && created <= snapshotAt ? created.ToUniversalTime() : null,
                VssSource, snapshotAt);
            Add(id, "persistent", s.Persistent, VssSource, snapshotAt);
            Add(id, "clientAccessible", s.ClientAccessible, VssSource, snapshotAt);
        }
        token.ThrowIfCancellationRequested();
        return rows.AsReadOnly();

        void Add(string entity, string field, object? value, string source, DateTimeOffset at, string? unit = null,
            string? status = null, string evidence = "Observed") =>
            rows.Add(new(entity, field, value, source, at.ToUniversalTime(), unit,
                ValueStatus: status ?? (value is null ? "Unresolved" : "Present"),
                EvidenceType: value is null ? "NotChecked" : evidence, Classification: DataClassification.Restricted));
    }

    // PERF_COUNTER_BULK_COUNT and PERF_AVERAGE_TIMER: use the provider clock, not wall-clock sleep.
    // Reject wrap/reset rather than guessing; provider names are sample-local, not persistent device IDs.
    private static ulong? Delta(ulong? a, ulong? b) => a is ulong start && b is ulong end && end >= start ? end - start : null;
    private static decimal? Seconds(Counter start, Counter end)
    {
        var ticks = Delta(start.Timestamp, end.Timestamp);
        if (ticks is not > 0 || start.Frequency is not > 0 || end.Frequency != start.Frequency) return null;
        decimal value = (decimal)ticks.Value / start.Frequency.Value;
        return value is >= 0.5m and <= 15m ? value : null;
    }

    private static bool Usable<T>(WindowsCpuDimmInventory.Sample<T> sample) => sample.Coverage is "Observed" or "Partial";
    private static T[] Bounded<T>(WindowsCpuDimmInventory.Sample<T> sample) => Usable(sample) ? sample.Rows.Take(Limit).ToArray() : [];
    private static string Coverage<T>(WindowsCpuDimmInventory.Sample<T> sample) =>
        sample.Coverage == "Observed" && sample.Rows.Count > Limit ? "Partial" : sample.Coverage;
    private static string Missing<T>(WindowsCpuDimmInventory.Sample<T> sample) =>
        sample.Coverage == "AccessDenied" ? "NotAccessible" : sample.Coverage == "NotCollected" ? "NotCollected" : "Unresolved";
}
