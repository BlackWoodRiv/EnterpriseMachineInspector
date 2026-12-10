using EMI.Domain;

namespace EMI.Application.Analysis;

public enum SuppliedGraphicsCoverage { Observed, Unsupported, AccessDenied, NotCollected }
public readonly record struct ApprovedDisplayPair(Guid Adapter, Guid Display);
public sealed record SuppliedGraphicsMemory(Guid Scope, Guid Snapshot, Guid Adapter, DateTimeOffset CapturedAt,
    SuppliedGraphicsCoverage Coverage, ulong? DedicatedBytes = null);
public sealed record SuppliedDisplayMode(Guid Scope, Guid Snapshot, ApprovedDisplayPair Pair, DateTimeOffset CapturedAt,
    SuppliedGraphicsCoverage Coverage, uint? Width = null, uint? Height = null, uint? RefreshMilliHertz = null);

/// <summary>Reports independent graphics memory and mode evidence from supplied records, without device access or activation claims.</summary>
public static class HardwareDisplayEvidenceReport
{
    private const int MaxPairs = 32;
    private const int MaxRows = 128;

    public static Collection Project(Guid scope, Guid snapshot, DateTimeOffset asOf,
        IReadOnlyList<ApprovedDisplayPair> approvedPairs, IReadOnlyList<SuppliedGraphicsMemory> memory,
        IReadOnlyList<SuppliedDisplayMode> modes)
    {
        const string description = "Supplied dedicated memory and display modes only. No active display or device query.";
        if (scope == Guid.Empty || snapshot == Guid.Empty || asOf == default ||
            approvedPairs is not { Count: > 0 and <= MaxPairs } ||
            approvedPairs.Any(pair => pair.Adapter == Guid.Empty || pair.Display == Guid.Empty) ||
            approvedPairs.Distinct().Count() != approvedPairs.Count)
            return new(RunStatus.Skipped, description, [], "DisplayEvidenceScopeInvalid");

        var adapters = approvedPairs.Select(pair => pair.Adapter).Distinct().ToArray();
        var byAdapter = Index(memory, adapters.ToHashSet(), row => (row.Scope, row.Snapshot, row.Adapter), scope, snapshot);
        var byPair = Index(modes, approvedPairs.ToHashSet(), row => (row.Scope, row.Snapshot, row.Pair), scope, snapshot);
        bool complete = true;
        var rows = new List<Observation>();
        for (int i = 0; i < adapters.Length; i++)
        {
            string entity = FormattableString.Invariant($"hardware.approvedGraphics:{i + 1}");
            var sample = byAdapter.GetValueOrDefault(adapters[i]);
            var row = sample.Row;
            string status = sample.Conflict ? "Unresolved" : row is null ? "NotCollected" :
                Status(row.Coverage, row.CapturedAt, row.DedicatedBytes.HasValue, row.DedicatedBytes.HasValue);
            Add(entity, "dedicatedMemoryBytes", row?.DedicatedBytes, status,
                "Supplied graphics memory", row?.CapturedAt, "bytes");
            complete &= status is "Present" or "NotSupported";
        }

        for (int i = 0; i < approvedPairs.Count; i++)
        {
            var pair = approvedPairs[i];
            string entity = FormattableString.Invariant($"hardware.approvedDisplay:{i + 1}");
            var sample = byPair.GetValueOrDefault(pair);
            var row = sample.Row;
            string status = sample.Conflict ? "Unresolved" : row is null ? "NotCollected" :
                Status(row.Coverage, row.CapturedAt, row.Width.HasValue || row.Height.HasValue || row.RefreshMilliHertz.HasValue,
                    row.Width is >= 1 and <= 65535 && row.Height is >= 1 and <= 65535 &&
                    row.RefreshMilliHertz is null or (>= 1 and <= 10_000_000));
            string source = "Supplied display mode";
            Add(entity, "approvedAdapterOrdinal", Array.IndexOf(adapters, pair.Adapter) + 1,
                "Present", "Approved adapter-display association", asOf, evidenceType: "Configured");
            Add(entity, "modeWidth", row?.Width, status, source, row?.CapturedAt, "pixels");
            Add(entity, "modeHeight", row?.Height, status, source, row?.CapturedAt, "pixels");
            Add(entity, "modeRefreshMilliHertz", row?.RefreshMilliHertz,
                status == "Present" && row?.RefreshMilliHertz is null ? "Missing" : status, source, row?.CapturedAt, "mHz");
            complete &= status == "NotSupported" || status == "Present" && row?.RefreshMilliHertz is not null;
        }
        return new(complete ? RunStatus.Success : RunStatus.Partial, description, rows.AsReadOnly());

        string Status(SuppliedGraphicsCoverage coverage, DateTimeOffset at, bool hasAny, bool valid) => coverage switch
        {
            _ when at == default || at > asOf => "Unresolved",
            SuppliedGraphicsCoverage.Observed when valid => "Present",
            SuppliedGraphicsCoverage.Unsupported when !hasAny => "NotSupported",
            SuppliedGraphicsCoverage.AccessDenied when !hasAny => "NotAccessible",
            SuppliedGraphicsCoverage.NotCollected when !hasAny => "NotCollected",
            _ => "Unresolved"
        };

        void Add(string entity, string field, object? value, string status, string source, DateTimeOffset? at, string? unit = null, string evidenceType = "Observed") =>
            rows.Add(new(entity, field, status == "Present" ? value : null, source,
                (status == "Present" && at.HasValue ? at.Value : asOf).ToUniversalTime(), unit,
                ValueStatus: status, EvidenceType: status == "Present" ? evidenceType : "NotChecked",
                Classification: DataClassification.Restricted));
    }

    private static Dictionary<TKey, (TRow? Row, bool Conflict)> Index<TKey, TRow>(
        IReadOnlyList<TRow> rows, HashSet<TKey> allowed, Func<TRow, (Guid Scope, Guid Snapshot, TKey Key)> select,
        Guid scope, Guid snapshot) where TKey : notnull where TRow : class
    {
        var index = new Dictionary<TKey, (TRow? Row, bool Conflict)>();
        if (rows is null || rows.Count > MaxRows)
            return index;
        int seen = 0;
        foreach (var row in rows)
        {
            if (++seen > MaxRows)
            {
                index.Clear();
                break;
            }
            if (row is null)
                continue;
            var (rowScope, rowSnapshot, key) = select(row);
            if (rowScope != scope || rowSnapshot != snapshot || !allowed.Contains(key))
                continue;
            if (!index.TryGetValue(key, out var previous))
                index[key] = (row, false);
            else if (!EqualityComparer<TRow>.Default.Equals(previous.Row, row))
                index[key] = (previous.Row, true);
        }
        return index;
    }
}
