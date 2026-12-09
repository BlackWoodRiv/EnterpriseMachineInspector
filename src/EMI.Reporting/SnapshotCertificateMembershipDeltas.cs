using System.Security.Cryptography;
using System.Text.Json;
using EMI.Domain;

namespace EMI.Reporting;

/// <summary>Compares public-certificate membership in canonical selected store scopes, not certificate trust.</summary>
internal static class SnapshotCertificateMembershipDeltas
{
    private static readonly string[] Stores = ["My", "CertificateAuthority", "Root"];
    private const int MaximumCertificatesPerStore = 1024;

    internal static IReadOnlyList<SnapshotFieldDelta> CompareCompatible(ScanReport baseline, ScanReport current)
    {
        var before = baseline.Runs.SingleOrDefault(run => run.Collector.Id == "17");
        var after = current.Runs.SingleOrDefault(run => run.Collector.Id == "17");
        if (before is null || after is null)
            return [];

        var deltas = new List<SnapshotFieldDelta>();
        bool sameProducer = !string.IsNullOrWhiteSpace(before.Collector.Version) &&
            before.Collector.Version == after.Collector.Version;
        foreach (var store in Stores)
        {
            string source = "X509Store:LocalMachine/" + store;
            var left = Read(before.Result, source);
            var right = Read(after.Result, source);
            foreach (var key in left.Identities.Keys.Union(right.Identities.Keys).Order(StringComparer.Ordinal))
            {
                bool had = left.Identities.TryGetValue(key, out int seenBefore);
                bool has = right.Identities.TryGetValue(key, out int seenAfter);
                var outcome = (seenBefore, seenAfter) switch
                {
                    (> 1, _) or (_, > 1) => SnapshotFieldChange.Ambiguous,
                    _ when !sameProducer => SnapshotFieldChange.Unknown,
                    _ when had && has && left.Usable && right.Usable => SnapshotFieldChange.Unchanged,
                    _ when left.Complete && right.Complete && had => SnapshotFieldChange.Removed,
                    _ when left.Complete && right.Complete && has => SnapshotFieldChange.Added,
                    _ => SnapshotFieldChange.Unknown
                };
                // Derive a stable comparison token; the original public fingerprint is never exported.
                var comparisonToken = Convert.ToHexStringLower(SHA256.HashData(Convert.FromHexString(key)));
                deltas.Add(new(new("17", $"certificateMembership/{store}/{comparisonToken}", "storeMembership"), outcome));
            }
        }
        return deltas.AsReadOnly();
    }

    private static StoreEvidence Read(Collection result, string source)
    {
        string prefix = source + "/";
        var versionRows = result.Observations.Where(row => row.Field == "sha256" &&
            row.Entity.StartsWith(prefix, StringComparison.Ordinal)).Take(MaximumCertificatesPerStore + 1).ToArray();
        var identities = new Dictionary<string, int>(StringComparer.Ordinal);
        bool hasInvalid = versionRows.Length > MaximumCertificatesPerStore;
        foreach (var row in versionRows.Take(MaximumCertificatesPerStore))
        {
            string label = row.Entity[prefix.Length..];
            if (Common(row, source, null) && label.Length == 64 && label.All(char.IsAsciiHexDigit) &&
                string.Equals(StringValue(row.Value), label, StringComparison.OrdinalIgnoreCase))
            {
                string key = label.ToLowerInvariant();
                identities[key] = identities.GetValueOrDefault(key) + 1;
            }
            else
                hasInvalid = true;
        }

        Observation[] Rows(string field) => result.Observations.Where(row => row.Entity == source &&
            row.Field == field).Take(2).ToArray();
        var readable = Rows("storeReadable");
        var count = Rows("readableCertificateCount");
        var limited = Rows("entryLimitReached");
        var unreadable = Rows("unreadableCertificateCount");
        bool usable = result is { ErrorCode: null, Status: RunStatus.Success or RunStatus.Partial } &&
            !hasInvalid && readable.Length == 1 && Common(readable[0], source, null) && Bool(readable[0].Value) == true;
        // The current collector emits unreadableCertificateCount only when entries were actually unreadable.
        bool complete = usable && count.Length == 1 && Common(count[0], source, "count") &&
            Count(count[0].Value) == versionRows.Length && identities.Count == versionRows.Length &&
            limited.Length == 1 && Common(limited[0], source, null) && Bool(limited[0].Value) == false &&
            (unreadable.Length == 0 || unreadable.Length == 1 && Common(unreadable[0], source, "count") &&
                Count(unreadable[0].Value) == 0);
        return new(identities, usable, complete);
    }

    private static bool Common(Observation row, string source, string? unit) =>
        row is { ValueStatus: "Present", EvidenceType: "Observed", Classification: DataClassification.Internal } &&
        row.Source == source && row.Unit == unit;

    private static string? StringValue(object? value) => value switch
    {
        string text => text,
        JsonElement element when element.ValueKind == JsonValueKind.String => element.GetString(),
        _ => null
    };

    private static bool? Bool(object? value) => value switch
    {
        bool flag => flag,
        JsonElement { ValueKind: JsonValueKind.True } => true,
        JsonElement { ValueKind: JsonValueKind.False } => false,
        _ => null
    };

    private static int? Count(object? value) => value switch
    {
        int count => count,
        JsonElement element when element.ValueKind == JsonValueKind.Number && element.TryGetInt32(out int count) => count,
        _ => null
    };

    private sealed record StoreEvidence(Dictionary<string, int> Identities, bool Usable, bool Complete);
}
