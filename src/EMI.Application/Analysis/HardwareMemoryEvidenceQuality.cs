using System.Text.Json;
using EMI.Domain;

namespace EMI.Application.Analysis;

public readonly record struct HardwareMemoryQuality(
    int Observed, int Missing, int Unavailable, int Invalid, int Ambiguous, int Ignored, bool LimitExceeded);

/// <summary>Assesses normalized module 03 memory coverage, not machine health or performance.</summary>
public static class HardwareMemoryEvidenceQuality
{
    public const int MaximumEvidenceRows = 4096;
    private static readonly (string Field, string Source, bool AllowsZero)[] Expected =
    [
        ("systemPageSize", "Environment.SystemPageSize", false),
        ("nativeAllocationGranularity", "GetNativeSystemInfo.dwAllocationGranularity", false),
        ("installedPhysical", "GetPhysicallyInstalledSystemMemory", false),
        ("usablePhysical", "GlobalMemoryStatusEx", false),
        ("availablePhysical", "GlobalMemoryStatusEx", true)
    ];

    public static HardwareMemoryQuality Summarize(IReadOnlyList<Observation> rows)
    {
        ArgumentNullException.ThrowIfNull(rows);
        if (rows.Count > MaximumEvidenceRows)
            return default(HardwareMemoryQuality) with { LimitExceeded = true };

        int observed = 0, missing = 0, unavailable = 0, invalid = 0, ambiguous = 0;
        int recognizedRows = 0;
        foreach (var slot in Expected)
        {
            var candidates = rows.Where(row => row?.Entity == "memory" && row.Field == slot.Field).ToArray();
            recognizedRows += candidates.Length;
            if (candidates.Length == 0) { missing++; continue; }
            if (candidates.Length > 1) { ambiguous++; continue; }

            var evidence = candidates[0];
            if (evidence.Source != slot.Source || evidence.Unit != "bytes" ||
                evidence.EvidenceType != "Observed" || evidence.ObservedAtUtc == default)
            {
                invalid++;
                continue;
            }

            switch (evidence.ValueStatus)
            {
                case "Present" when ReadUnsignedBytes(evidence.Value) is ulong bytes && (bytes != 0 || slot.AllowsZero):
                    observed++; break;
                case "Missing" when evidence.Value is null:
                    missing++; break;
                case "NotAccessible" or "Unresolved" or "NotCollected" when evidence.Value is null:
                    unavailable++; break;
                default:
                    invalid++; break;
            }
        }
        return new(observed, missing, unavailable, invalid, ambiguous, rows.Count - recognizedRows, false);
    }

    private static ulong? ReadUnsignedBytes(object? raw) => raw switch
    {
        ulong bytes => bytes,
        uint bytes => bytes,
        long bytes when bytes >= 0 => (ulong)bytes,
        int bytes when bytes >= 0 => (ulong)bytes,
        JsonElement { ValueKind: JsonValueKind.Number } json when json.TryGetUInt64(out ulong bytes) => bytes,
        _ => null
    };
}
